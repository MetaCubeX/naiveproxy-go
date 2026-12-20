package core

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestChaosProtector(t *testing.T) {
	var rc referenceCases
	random := quicheRandom{state: [4]uint64{1, 2, 3, 4}}
	rnd := rand.New(rand.NewSource(65))
	for i := 0; i < 1024; i++ {
		offset := uint64(rnd.Intn(700))
		n := 1 + rnd.Intn(1280)
		pad := 1 + rnd.Intn(1320-n)
		ack := i%3 == 0
		var frames []quicFrame
		if ack {
			frames = append(frames, quicFrame{typ: fAck, ack: &ackFrame{}})
		}
		frames = append(frames, quicFrame{typ: fCrypto, offset: offset, dataLength: uint16(n)}, quicFrame{typ: fPadding, value: uint64(pad)})
		var description strings.Builder
		c := chaosProtector{random: &random}
		if !c.ingestFrames(frames) {
			t.Fatal("ingest")
		}
		c.splitCryptoFrame()
		c.addPingFrames()
		c.spreadPadding()
		c.reorderFrames()
		for _, f := range c.frames {
			switch f.typ {
			case fCrypto:
				fmt.Fprintf(&description, "c%d+%d", f.offset, f.dataLength)
			case fPadding:
				fmt.Fprintf(&description, "p%d", f.value)
			case fAck:
				description.WriteByte('a')
			case fPing:
				description.WriteByte('g')
			}
		}
		rc.check(fmt.Sprint("C ", offset, " ", n, " ", pad, " ", bit(ack)), description.String())
	}
	rc.run(t, "4c71ac098fda4c44d09959a54b6918e07b65cdc6dd7a6fa5f8d38b27ef48a210")
}

func TestMultiPacketChaos(t *testing.T) {
	random := quicheRandom{state: [4]uint64{1, 2, 3, 4}}
	q := newQuicFramer()
	k := testPeerFramer(nil)
	cid := connectionID("serverid")
	if err := k.visitor.installInitialCrypters(cid); err != nil {
		t.Fatal(err)
	}
	k.decrypter[initial] = k.encrypter[initial]
	q.encrypter[initial] = k.encrypter[initial]
	pc := newPacketCreator(&random, q, cid)
	for _, length := range []int{1320, 1350, 1536, 1931, 2457, 3180, 5000} {
		input := make([]byte, length)
		random.insecureRandBytes(input)
		q.dataProducer = &Session{}
		b := &q.dataProducer.cryptoStream.substreams[initialData].sendBuffer
		b.saveStreamData(input)
		seq := newStreamSequencer()
		builder := pc.startPacket(initial, 1, 1350)
		middle, ok := builder.multiPacketChaosProtect(length, b.streamBytesWritten)
		if !ok || middle.lo < 55 || middle.lo > 86 || middle.hi >= b.streamOffset {
			t.Fatal(middle)
		}
		for {
			builder.packetNumber = pc.assignPacketNumber(&builder.header)
			c := coalescedPacket{limit: 1350}
			if !builder.serializePacket(c.getPacketBuffer(builder.limit), false) || !c.maybeCoalescePacket(&builder, c.limit) {
				t.Fatal("coalesce")
			}
			data, e := pc.serializeCoalescedPacket(&c, make([]byte, 1350))
			if e != nil || len(data) != 1350 {
				t.Fatal(len(data), e)
			}
			r := newReader(data)
			var h packetHeader
			k.expectedClientConnectionIDLength = 8
			if !k.processIETFPacketHeader(&r, &h) {
				t.Fatal(k.detailedError)
			}
			if !k.maybeProcessIETFLength(&r, &h) || k.takeTestCoalescedPacket() != nil {
				t.Fatal(k.detailedError)
			}
			ad, ok := removeHeaderProtection(&r, &h, noPacketNumber, k.decrypter[initial], &h.packetNumber, make([]byte, 1350))
			if !ok {
				t.Fatal("hp")
			}
			plain, ok := k.decrypter[initial].decryptPacket(h.packetNumber, ad, r.ReadRemainingPayload(), make([]byte, 1350))
			if !ok {
				t.Fatal("decrypt")
			}
			r = newReader(plain)
			err := q.collectIETFFrameData(&r, initial, func(f quicFrame) error {
				if f.typ == fCrypto {
					_, err := seq.onCryptoFrame(f)
					return err
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if middle.empty() {
				break
			}
			builder = pc.startPacket(initial, 1, 1350)
			middle.lo += builder.consumeCryptoDataToFillCurrentPacket(middle.length(), middle.lo, notRetransmission)
		}
		output := make([]byte, length)
		if n, err := seq.readv(output); err != nil || n != length || !bytes.Equal(input, output) {
			t.Fatal("corrupt CRYPTO")
		}
	}
}
