// Host clock for the NMEA2000 library: deterministic and advancing 300 ms on
// every read, so Open() walks its scheduler (os_OpenCAN -> os_WaitOpen ->
// os_Open) and reassembly timeouts expire without wall-clock dependence.
#include <cstdint>

static uint64_t fake_ms = 1000;

uint64_t N2kMillis64() {
	fake_ms += 300;
	return fake_ms;
}

uint32_t N2kMillis() { return (uint32_t)N2kMillis64(); }

extern "C" void fuzz_reset_clock() { fake_ms = 1000; }
