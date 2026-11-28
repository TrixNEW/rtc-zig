// libdatachannel side of the transport benchmarks. Same workloads and JSON
// output as benchmarks/rtc.zig: two peer connections in one process over
// loopback, with DTLS and SCTP.
//
//     bench rtt <round trips>
//     bench throughput <message size> <seconds> [reliable|unreliable]
//     bench connect <connections>
//     bench connect-serial <connections>

#include <rtc/rtc.h>

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t cpu_ns(void) {
	struct rusage usage;
	getrusage(RUSAGE_SELF, &usage);
	return ((uint64_t)usage.ru_utime.tv_sec + (uint64_t)usage.ru_stime.tv_sec) * 1000000000ull +
	       ((uint64_t)usage.ru_utime.tv_usec + (uint64_t)usage.ru_stime.tv_usec) * 1000ull;
}

static uint64_t resident_bytes(void) {
	FILE *f = fopen("/proc/self/statm", "r");
	if (!f) return 0;
	unsigned long size = 0, resident = 0;
	if (fscanf(f, "%lu %lu", &size, &resident) != 2) resident = 0;
	fclose(f);
	return (uint64_t)resident * (uint64_t)sysconf(_SC_PAGESIZE);
}

typedef struct Pair Pair;

typedef struct {
	int pc;
	int reliable;
	int unreliable;
	Pair *pair;
	int is_offerer;
} Side;

struct Pair {
	Side a, b;
	atomic_int open_on_b;
	atomic_int failed;
	uint64_t started;
	_Atomic uint64_t ready_at;
	void (*on_message)(Pair *pair, int dc, const char *data, int size);
	void *user;
};

static void fail(const char *what) {
	fprintf(stderr, "libdatachannel bench: %s\n", what);
	exit(1);
}

static void on_state(int pc, rtcState state, void *ptr) {
	(void)pc;
	Side *side = ptr;
	if (state == RTC_FAILED) atomic_store(&side->pair->failed, 1);
}

static void on_description(int pc, const char *sdp, const char *type, void *ptr) {
	(void)pc;
	Side *side = ptr;
	Side *other = side->is_offerer ? &side->pair->b : &side->pair->a;
	if (rtcSetRemoteDescription(other->pc, sdp, type) < 0) fail("set remote description");
}

static void on_candidate(int pc, const char *candidate, const char *mid, void *ptr) {
	(void)pc;
	Side *side = ptr;
	Side *other = side->is_offerer ? &side->pair->b : &side->pair->a;
	rtcAddRemoteCandidate(other->pc, candidate, mid);
}

static void on_message(int dc, const char *data, int size, void *ptr) {
	Side *side = ptr;
	side->pair->on_message(side->pair, dc, data, size);
}

static void on_open(int dc, void *ptr) {
	(void)dc;
	Side *side = ptr;
	if (side->is_offerer) return;
	if (atomic_fetch_add(&side->pair->open_on_b, 1) + 1 == 2) atomic_store(&side->pair->ready_at, now_ns());
}

static void attach(Side *side, int dc) {
	rtcSetUserPointer(dc, side);
	rtcSetMessageCallback(dc, on_message);
	rtcSetOpenCallback(dc, on_open);
}

static void on_data_channel(int pc, int dc, void *ptr) {
	(void)pc;
	Side *side = ptr;
	char label[64];
	rtcGetDataChannelLabel(dc, label, sizeof label);
	if (strcmp(label, "ReliableDataChannel") == 0) side->reliable = dc;
	else side->unreliable = dc;
	attach(side, dc);
	// The open callback may already have fired before it was attached.
	if (rtcIsOpen(dc)) on_open(dc, side);
}

static void ignore_message(Pair *pair, int dc, const char *data, int size) {
	(void)pair, (void)dc, (void)data, (void)size;
}

static int create_pc(Side *side) {
	rtcConfiguration config;
	memset(&config, 0, sizeof config);
	config.bindAddress = "127.0.0.1";
	config.maxMessageSize = 262144;
	int pc = rtcCreatePeerConnection(&config);
	if (pc < 0) fail("create peer connection");
	rtcSetUserPointer(pc, side);
	rtcSetLocalDescriptionCallback(pc, on_description);
	rtcSetLocalCandidateCallback(pc, on_candidate);
	rtcSetStateChangeCallback(pc, on_state);
	rtcSetDataChannelCallback(pc, on_data_channel);
	return pc;
}

static void start_pair(Pair *pair) {
	memset(pair, 0, sizeof *pair);
	pair->on_message = ignore_message;
	pair->a.pair = pair;
	pair->b.pair = pair;
	pair->a.is_offerer = 1;
	pair->b.pc = create_pc(&pair->b);
	pair->a.pc = create_pc(&pair->a);
	pair->started = now_ns();

	rtcDataChannelInit reliable;
	memset(&reliable, 0, sizeof reliable);
	pair->a.reliable = rtcCreateDataChannelEx(pair->a.pc, "ReliableDataChannel", &reliable);
	rtcDataChannelInit unreliable;
	memset(&unreliable, 0, sizeof unreliable);
	unreliable.reliability.unordered = true;
	unreliable.reliability.maxRetransmits = 0;
	unreliable.reliability.unreliable = true;
	pair->a.unreliable = rtcCreateDataChannelEx(pair->a.pc, "UnreliableDataChannel", &unreliable);
	if (pair->a.reliable < 0 || pair->a.unreliable < 0) fail("create data channel");
	attach(&pair->a, pair->a.reliable);
	attach(&pair->a, pair->a.unreliable);
}

static void wait_ready(Pair *pairs, int count) {
	uint64_t deadline = now_ns() + 300ull * 1000000000ull;
	for (int i = 0; i < count; i++) {
		while (atomic_load(&pairs[i].ready_at) == 0) {
			if (atomic_load(&pairs[i].failed)) fail("connection failed");
			if (now_ns() > deadline) fail("connect timeout");
			usleep(200);
		}
		// The answerer's side is up; wait for the offerer's channels too.
		while (!rtcIsOpen(pairs[i].a.reliable) || !rtcIsOpen(pairs[i].a.unreliable)) usleep(200);
	}
}

static int compare(const void *x, const void *y) {
	uint64_t a = *(const uint64_t *)x, b = *(const uint64_t *)y;
	return a < b ? -1 : a > b;
}

static double percentile(uint64_t *sorted, size_t len, double p) {
	return (double)sorted[(size_t)((double)(len - 1) * p / 100.0)] / 1000.0;
}

// rtt: B echoes, A waits for each echo before sending the next.

typedef struct {
	pthread_mutex_t lock;
	pthread_cond_t cond;
	uint64_t echoed;
} RttState;

static void rtt_message(Pair *pair, int dc, const char *data, int size) {
	if (dc == pair->b.reliable) {
		rtcSendMessage(dc, data, size);
		return;
	}
	RttState *state = pair->user;
	uint64_t seq;
	memcpy(&seq, data, sizeof seq);
	pthread_mutex_lock(&state->lock);
	state->echoed = seq + 1;
	pthread_cond_signal(&state->cond);
	pthread_mutex_unlock(&state->lock);
}

static void rtt(size_t count) {
	Pair pair;
	start_pair(&pair);
	wait_ready(&pair, 1);
	RttState state = {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0};
	pair.user = &state;
	pair.on_message = rtt_message;

	uint64_t *samples = calloc(count, sizeof *samples);
	char message[64] = {0};
	uint64_t cpu_start = cpu_ns();
	for (uint64_t i = 0; i < count + 200; i++) {
		memcpy(message, &i, sizeof i);
		uint64_t sent = now_ns();
		if (rtcSendMessage(pair.a.reliable, message, sizeof message) < 0) fail("send");
		pthread_mutex_lock(&state.lock);
		while (state.echoed != i + 1) pthread_cond_wait(&state.cond, &state.lock);
		pthread_mutex_unlock(&state.lock);
		if (i >= 200) samples[i - 200] = now_ns() - sent;
	}
	uint64_t cpu = cpu_ns() - cpu_start;
	qsort(samples, count, sizeof *samples, compare);
	printf("{\"implementation\":\"libdatachannel\",\"workload\":\"rtt\",\"count\":%zu,\"p50_us\":%.3f,"
	       "\"p95_us\":%.3f,\"p99_us\":%.3f,\"p999_us\":%.3f,\"cpu_us_per_round_trip\":%.3f}\n",
	       count, percentile(samples, count, 50), percentile(samples, count, 95), percentile(samples, count, 99),
	       percentile(samples, count, 99.9), (double)cpu / 1000.0 / (double)count);
	free(samples);
}

// throughput: A sends as fast as buffered amount allows, B counts.

typedef struct {
	int size;
	atomic_ullong received;
	_Atomic uint64_t first_at;
	_Atomic uint64_t last_at;
	atomic_ullong out_of_order;
	atomic_ullong corrupt;
	uint64_t expected;
	pthread_mutex_t lock;
	pthread_cond_t cond;
	int low;
} ThroughputState;

static void throughput_message(Pair *pair, int dc, const char *data, int size) {
	ThroughputState *state = pair->user;
	if (dc != pair->b.reliable && dc != pair->b.unreliable) return;
	if (size != state->size) {
		atomic_fetch_add(&state->corrupt, 1);
		return;
	}
	uint64_t seq;
	memcpy(&seq, data, sizeof seq);
	if (seq < state->expected) atomic_fetch_add(&state->out_of_order, 1);
	state->expected = seq + 1;
	uint64_t t = now_ns();
	uint64_t zero = 0;
	atomic_compare_exchange_strong(&state->first_at, &zero, t);
	atomic_store(&state->last_at, t);
	atomic_fetch_add(&state->received, 1);
}

static void on_buffered_low(int dc, void *ptr) {
	(void)dc;
	Side *side = ptr;
	ThroughputState *state = side->pair->user;
	pthread_mutex_lock(&state->lock);
	state->low = 1;
	pthread_cond_signal(&state->cond);
	pthread_mutex_unlock(&state->lock);
}

static void throughput(int size, uint64_t seconds, int reliable) {
	Pair pair;
	start_pair(&pair);
	wait_ready(&pair, 1);
	ThroughputState state;
	memset(&state, 0, sizeof state);
	state.size = size;
	pthread_mutex_init(&state.lock, NULL);
	pthread_cond_init(&state.cond, NULL);
	pair.user = &state;
	pair.on_message = throughput_message;

	int dc = reliable ? pair.a.reliable : pair.a.unreliable;
	const size_t high = 1 << 20, low = 256 << 10;
	rtcSetBufferedAmountLowThreshold(dc, low);
	rtcSetBufferedAmountLowCallback(dc, on_buffered_low);

	char *message = malloc(size);
	memset(message, 0x5a, size);
	uint64_t sent = 0;
	uint64_t cpu_start = cpu_ns();
	uint64_t start = now_ns();
	while (now_ns() - start < seconds * 1000000000ull) {
		memcpy(message, &sent, sizeof sent);
		if (rtcSendMessage(dc, message, size) < 0) fail("send");
		sent++;
		if ((size_t)rtcGetBufferedAmount(dc) > high) {
			pthread_mutex_lock(&state.lock);
			state.low = 0;
			while (!state.low && (size_t)rtcGetBufferedAmount(dc) > low) {
				struct timespec until;
				clock_gettime(CLOCK_REALTIME, &until);
				until.tv_nsec += 10000000;
				if (until.tv_nsec >= 1000000000) until.tv_sec++, until.tv_nsec -= 1000000000;
				pthread_cond_timedwait(&state.cond, &state.lock, &until);
			}
			pthread_mutex_unlock(&state.lock);
		}
	}
	usleep(500000);
	uint64_t cpu = cpu_ns() - cpu_start;
	uint64_t received = atomic_load(&state.received);
	double elapsed = (double)(atomic_load(&state.last_at) - atomic_load(&state.first_at)) / 1e9;
	if (elapsed <= 0) elapsed = 1e-9;
	printf("{\"implementation\":\"libdatachannel\",\"workload\":\"throughput\",\"size\":%d,\"reliable\":%s,"
	       "\"sent\":%llu,\"received\":%llu,\"messages_per_second\":%.3f,\"mib_per_second\":%.3f,"
	       "\"delivery_rate\":%.3f,\"out_of_order\":%llu,\"corrupt\":%llu,\"cpu_us_per_message\":%.3f}\n",
	       size, reliable ? "true" : "false", (unsigned long long)sent, (unsigned long long)received,
	       (double)received / elapsed, (double)received * size / elapsed / (1024.0 * 1024.0),
	       (double)received / (double)(sent ? sent : 1), (unsigned long long)atomic_load(&state.out_of_order),
	       (unsigned long long)atomic_load(&state.corrupt), (double)cpu / 1000.0 / (double)(received ? received : 1));
	free(message);
}

static void connect_many(int count) {
	Pair *pairs = calloc(count, sizeof *pairs);
	uint64_t rss_before = resident_bytes();
	uint64_t cpu_start = cpu_ns();
	uint64_t start = now_ns();
	for (int i = 0; i < count; i++) start_pair(&pairs[i]);
	wait_ready(pairs, count);
	uint64_t total = now_ns() - start;
	uint64_t cpu = cpu_ns() - cpu_start;
	sleep(1);
	uint64_t rss_after = resident_bytes();

	uint64_t *latency = calloc(count, sizeof *latency);
	for (int i = 0; i < count; i++) latency[i] = pairs[i].ready_at - pairs[i].started;
	qsort(latency, count, sizeof *latency, compare);
	printf("{\"implementation\":\"libdatachannel\",\"workload\":\"connect\",\"connections\":%d,\"total_ms\":%.3f,"
	       "\"connections_per_second\":%.3f,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"rss_per_connection_kib\":%.3f,"
	       "\"cpu_ms_per_connection\":%.3f}\n",
	       count, (double)total / 1e6, (double)count / ((double)total / 1e9), percentile(latency, count, 50) / 1000.0,
	       percentile(latency, count, 99) / 1000.0,
	       (double)(rss_after > rss_before ? rss_after - rss_before : 0) / 1024.0 / (double)(count * 2),
	       (double)cpu / 1e6 / (double)count);
}

// One connection at a time, so each latency is measured alone and warm.
static void connect_serial(int count) {
	uint64_t *latency = calloc(count, sizeof *latency);
	for (int i = 0; i < count; i++) {
		Pair pair;
		start_pair(&pair);
		wait_ready(&pair, 1);
		latency[i] = pair.ready_at - pair.started;
		rtcDeletePeerConnection(pair.a.pc);
		rtcDeletePeerConnection(pair.b.pc);
	}
	qsort(latency, count, sizeof *latency, compare);
	printf("{\"implementation\":\"libdatachannel\",\"workload\":\"connect-serial\",\"connections\":%d,\"p50_ms\":%.3f,"
	       "\"p99_ms\":%.3f,\"max_ms\":%.3f}\n",
	       count, percentile(latency, count, 50) / 1000.0, percentile(latency, count, 99) / 1000.0,
	       percentile(latency, count, 100) / 1000.0);
}

int main(int argc, char **argv) {
	if (argc < 3) fail("usage: bench rtt|throughput|connect ...");
	rtcInitLogger(RTC_LOG_ERROR, NULL);
	if (strcmp(argv[1], "rtt") == 0) rtt(strtoull(argv[2], NULL, 10));
	else if (strcmp(argv[1], "throughput") == 0 && argc >= 4)
		throughput(atoi(argv[2]), strtoull(argv[3], NULL, 10), argc < 5 || strcmp(argv[4], "reliable") == 0);
	else if (strcmp(argv[1], "connect") == 0) connect_many(atoi(argv[2]));
	else if (strcmp(argv[1], "connect-serial") == 0) connect_serial(atoi(argv[2]));
	else fail("unknown workload");
	// Exit without teardown: connection cleanup is not part of any measurement.
	fflush(stdout);
	_exit(0);
}
