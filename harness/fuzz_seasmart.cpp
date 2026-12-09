// libFuzzer harness: NMEA2000 library Seasmart ($PCDIN) text -> tN2kMsg -> text.
// Seasmart is how several Wi-Fi/NMEA gateways carry NMEA 2000 over TCP/UDP.
#include <cstdint>
#include <cstring>
#include <string>

#include "N2kMsg.h"
#include "Seasmart.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	std::string line(reinterpret_cast<const char *>(data), size);
	tN2kMsg msg;
	uint32_t timestamp = 0;
	if (SeasmartToN2k(line.c_str(), timestamp, msg)) {
		char out[512];
		N2kToSeasmart(msg, timestamp, out, sizeof(out));
		char tiny[8];
		N2kToSeasmart(msg, timestamp, tiny, sizeof(tiny));
	}
	return 0;
}
