// Interop peer for rtc-zig built on libdatachannel. Same protocol as
// interop/pion: one JSON description line each way over stdin and stdout,
// every data channel message echoed back, exit when stdin closes.
//
//     peer -role=offer|answer

#include <rtc/rtc.h>

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int gathered = 0;
static int closed = 0;
static int channels[2], channel_count = 0;

static void fail(const char *what) {
	fprintf(stderr, "libdatachannel: %s\n", what);
	exit(1);
}

static void on_gathering(int pc, rtcGatheringState state, void *ptr) {
	(void)pc, (void)ptr;
	if (state != RTC_GATHERING_COMPLETE) return;
	pthread_mutex_lock(&lock);
	gathered = 1;
	pthread_cond_signal(&cond);
	pthread_mutex_unlock(&lock);
}

static void on_state(int pc, rtcState state, void *ptr) {
	(void)pc, (void)ptr;
	static const char *names[] = {"new", "connecting", "connected", "disconnected", "failed", "closed"};
	fprintf(stderr, "libdatachannel: connection %s\n", names[state]);
	if (state == RTC_FAILED) exit(1);
	if (state == RTC_CLOSED) {
		pthread_mutex_lock(&lock);
		closed = 1;
		pthread_cond_signal(&cond);
		pthread_mutex_unlock(&lock);
	}
}

static void on_message(int dc, const char *data, int size, void *ptr) {
	(void)ptr;
	rtcSendMessage(dc, data, size);
}

static void on_open(int dc, void *ptr) {
	(void)ptr;
	char label[64];
	rtcGetDataChannelLabel(dc, label, sizeof label);
	fprintf(stderr, "libdatachannel: open %s\n", label);
}

static void on_closed(int dc, void *ptr) {
	(void)dc, (void)ptr;
	fprintf(stderr, "libdatachannel: closed channel\n");
}

static void attach(int dc) {
	pthread_mutex_lock(&lock);
	if (dc < 0 || channel_count == 2 || closed) {
		pthread_mutex_unlock(&lock);
		fail("unexpected data channel");
	}
	channels[channel_count++] = dc;
	pthread_mutex_unlock(&lock);
	rtcSetMessageCallback(dc, on_message);
	rtcSetOpenCallback(dc, on_open);
	rtcSetClosedCallback(dc, on_closed);
}

static void on_data_channel(int pc, int dc, void *ptr) {
	(void)pc, (void)ptr;
	attach(dc);
}

static void publish(int pc) {
	pthread_mutex_lock(&lock);
	while (!gathered) pthread_cond_wait(&cond, &lock);
	pthread_mutex_unlock(&lock);

	static char sdp[16384], type[16], line[40000];
	if (rtcGetLocalDescription(pc, sdp, sizeof sdp) < 0) fail("local description");
	if (rtcGetLocalDescriptionType(pc, type, sizeof type) < 0) fail("local description type");
	size_t at = (size_t)snprintf(line, sizeof line, "{\"type\":\"%s\",\"sdp\":\"", type);
	for (const char *c = sdp; *c && at + 8 < sizeof line; c++) {
		if (*c == '\r') at += (size_t)snprintf(line + at, sizeof line - at, "\\r");
		else if (*c == '\n') at += (size_t)snprintf(line + at, sizeof line - at, "\\n");
		else if (*c == '"' || *c == '\\') line[at++] = '\\', line[at++] = *c;
		else line[at++] = *c;
	}
	snprintf(line + at, sizeof line - at, "\"}\n");
	fputs(line, stdout);
	fflush(stdout);
}

// Reads one {"type":...,"sdp":...} line; only the escapes our writers use are handled.
static void read_description(char *type, size_t type_size, char *sdp, size_t sdp_size) {
	static char line[40000];
	if (!fgets(line, sizeof line, stdin)) fail("no description");
	const char *t = strstr(line, "\"type\":\"");
	const char *s = strstr(line, "\"sdp\":\"");
	if (!t || !s) fail("malformed description");
	t += 8;
	size_t n = 0;
	while (*t && *t != '"' && n + 1 < type_size) type[n++] = *t++;
	type[n] = 0;
	s += 7;
	n = 0;
	while (*s && *s != '"' && n + 1 < sdp_size) {
		if (*s == '\\') {
			s++;
			sdp[n++] = *s == 'r' ? '\r' : *s == 'n' ? '\n' : *s;
			s++;
		} else {
			sdp[n++] = *s++;
		}
	}
	sdp[n] = 0;
}

int main(int argc, char **argv) {
	alarm(60);
	int offer = argc > 1 && strcmp(argv[1], "-role=offer") == 0;
	rtcInitLogger(RTC_LOG_WARNING, NULL);

	rtcConfiguration config;
	memset(&config, 0, sizeof config);
	config.bindAddress = "127.0.0.1";
	config.disableAutoNegotiation = true;
	int pc = rtcCreatePeerConnection(&config);
	if (pc < 0) fail("create peer connection");
	rtcSetGatheringStateChangeCallback(pc, on_gathering);
	rtcSetStateChangeCallback(pc, on_state);
	rtcSetDataChannelCallback(pc, on_data_channel);

	static char type[16], sdp[16384];
	if (offer) {
		rtcDataChannelInit reliable;
		memset(&reliable, 0, sizeof reliable);
		attach(rtcCreateDataChannelEx(pc, "ReliableDataChannel", &reliable));
		rtcDataChannelInit unreliable;
		memset(&unreliable, 0, sizeof unreliable);
		unreliable.reliability.unordered = true;
		unreliable.reliability.unreliable = true;
		unreliable.reliability.maxRetransmits = 0;
		attach(rtcCreateDataChannelEx(pc, "UnreliableDataChannel", &unreliable));
		rtcSetLocalDescription(pc, "offer");
		publish(pc);
		read_description(type, sizeof type, sdp, sizeof sdp);
		if (rtcSetRemoteDescription(pc, sdp, type) < 0) fail("set remote description");
	} else {
		read_description(type, sizeof type, sdp, sizeof sdp);
		if (rtcSetRemoteDescription(pc, sdp, type) < 0) fail("set remote description");
		rtcSetLocalDescription(pc, "answer");
		publish(pc);
	}

	char drain[256];
	while (fgets(drain, sizeof drain, stdin)) {
	}
	// Finish asynchronous close before rtcCleanup clears the global handle maps.
	alarm(15);
	if (rtcClosePeerConnection(pc) < 0) fail("close peer connection");
	pthread_mutex_lock(&lock);
	while (!closed) pthread_cond_wait(&cond, &lock);
	pthread_mutex_unlock(&lock);
	for (int i = 0; i < channel_count; ++i)
		if (rtcDeleteDataChannel(channels[i]) < 0) fail("delete data channel");
	if (rtcDeletePeerConnection(pc) < 0) fail("delete peer connection");
	rtcCleanup();
	return 0;
}
