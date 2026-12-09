// libFuzzer harness: NMEA2000 library tActisenseReader, the parser for the
// Actisense NGT-1 serial/USB framing (DLE/STX ... DLE/ETX with escaping).
// Used by gateways and loggers that read an NGT-1, or a PC-side stream, and
// turn it into tN2kMsg objects.
#include <cstdint>
#include <cstring>

#include "ActisenseReader.h"
#include "N2kMsg.h"
#include "N2kStream.h"

namespace {

struct ByteStream : public N2kStream {
	const uint8_t *p = nullptr;
	size_t n = 0;
	int read() override {
		if (!n)
			return -1;
		n--;
		return *p++;
	}
	int peek() override { return n ? *p : -1; }
	size_t write(const uint8_t *, size_t size) override { return size; }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ByteStream stream;
	stream.p = data;
	stream.n = size;

	tActisenseReader reader;
	reader.SetReadStream(&stream);
	reader.SetDefaultSource(65);

	tN2kMsg msg;
	for (int guard = 0; guard < 4096 && stream.n; guard++) {
		if (reader.GetMessageFromStream(msg, true)) {
			int idx = 0;
			while (idx < msg.DataLen)
				(void)msg.GetByte(idx);
		}
	}
	return 0;
}
