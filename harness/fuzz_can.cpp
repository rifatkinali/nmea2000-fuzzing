// libFuzzer harness: NMEA2000 library CAN frame ingestion.
//
// A tNMEA2000 subclass whose CANGetFrame() hands out frames from the fuzz input
// (13 bytes each: 4-byte CAN id, 1-byte len, 8 data bytes). ParseMessages()
// then runs fast-packet and ISO transport reassembly, system message handling
// (address claim, ISO request, commanded address, group functions with the
// default handlers), the device list and a message handler that calls the
// library's own PGN parsers for the message types carrying strings.
#include <cstdint>
#include <cstring>
#include <ctime>

#include "N2kDeviceList.h"
#include "N2kMessages.h"
#include "NMEA2000.h"

namespace {

struct FuzzCAN : public tNMEA2000 {
	const uint8_t *frames = nullptr;
	size_t remaining = 0;

	bool CANOpen() override { return true; }
	bool CANSendFrame(unsigned long, unsigned char, const unsigned char *, bool) override { return true; }
	bool CANGetFrame(unsigned long &id, unsigned char &len, unsigned char *buf) override {
		if (remaining < 13)
			return false;
		id = (unsigned long)frames[0] | ((unsigned long)frames[1] << 8) |
		     ((unsigned long)frames[2] << 16) | ((unsigned long)frames[3] << 24);
		len = frames[4] % 9;
		memcpy(buf, frames + 5, 8);
		frames += 13;
		remaining -= 13;
		return true;
	}
};

void handler(const tN2kMsg &m) {
	char a[21], b[21], c[21], d[21];
	size_t sa = sizeof(a), sb = sizeof(b), sc = sizeof(c);
	uint8_t u8a, u8b;
	uint16_t u16a, u16b;
	uint32_t u32a, u32b;
	double da, db, dc, dd, de, df, dg;
	unsigned short usa, usb, usc, usd;
	unsigned char uca, ucb;
	tN2kAISRepeat rep;
	tN2kAISTransceiverInformation inf;
	tN2kAISVersion ver;
	tN2kGNSStype gnss;
	tN2kAISDTE dte;
	tN2kHeadingReference href;
	switch (m.PGN) {
	case 126996:
		ParseN2kPGN126996(m, usa, usb, sizeof(a), a, sizeof(b), b, sizeof(c), c, sizeof(d), d, uca, ucb);
		break;
	case 126998:
		ParseN2kPGN126998(m, sa, a, sb, b, sc, c);
		break;
	case 129794: {
		uint8_t vt;
		ParseN2kPGN129794(m, u8a, rep, u32a, u32b, a, sizeof(a), b, sizeof(b), vt, da, db, dc, dd, u16a, de, df, c, sizeof(c), ver, gnss, dte, inf, u8b);
		break;
	}
	case 129809:
		ParseN2kPGN129809(m, u8a, rep, u32a, a, sizeof(a), inf, u8b);
		break;
	case 127250:
		ParseN2kPGN127250(m, uca, da, db, dc, href);
		break;
	default:
		break;
	}
	// generic walk with the bounded getters
	int idx = 0;
	while (idx < m.DataLen) {
		(void)m.GetByte(idx);
		(void)m.Get2ByteUInt(idx);
		size_t vs = sizeof(d);
		m.GetVarStr(vs, d, idx);
	}
}

} // namespace

extern "C" void fuzz_reset_clock();

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 2)
		return 0;
	fuzz_reset_clock();
	FuzzCAN n2k;
	n2k.SetProductInformation("00000001", 100, "Fuzz", "1.0", "1.0");
	n2k.SetDeviceInformation(1, 130, 25, 2046);
	n2k.SetMode((data[0] & 1) ? tNMEA2000::N2km_ListenAndNode : tNMEA2000::N2km_NodeOnly, 22);
	n2k.EnableForward(false);
	n2k.SetMsgHandler(handler);
	tN2kDeviceList devices(&n2k);
	// Open() is a scheduler-driven state machine (os_OpenCAN -> os_WaitOpen ->
	// os_Open, 200 ms); the fake clock advances 300 ms per read. Frames must not
	// be offered before os_Open, because the waiting state drains them unseen.
	for (int i = 0; i < 8 && !n2k.IsOpen(); i++)
		n2k.Open();
	if (!n2k.IsOpen())
		return 0;
	n2k.frames = data + 1;
	n2k.remaining = size - 1;
	for (int i = 0; i < 64 && n2k.remaining >= 13; i++)
		n2k.ParseMessages();
	n2k.ParseMessages();
	return 0;
}
