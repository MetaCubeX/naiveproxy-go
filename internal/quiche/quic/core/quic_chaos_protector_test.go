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
	random := QuicheRandom{state: [4]uint64{1, 2, 3, 4}}
	rnd := rand.New(rand.NewSource(65))
	for i := 0; i < 1024; i++ {
		offset := uint64(rnd.Intn(700))
		n := 1 + rnd.Intn(1280)
		pad := 1 + rnd.Intn(1320-n)
		ack := i%3 == 0
		var frames []quicFrame
		if ack {
			frames = append(frames, (&ackFrame{}).quicFrame())
		}
		frames = append(frames, cryptoFrame{offset: offset, dataLength: uint16(n)}.quicFrame(), paddingFrame{numPaddingBytes: int32(pad)}.quicFrame())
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
			case frameCrypto:
				fmt.Fprintf(&description, "c%d+%d", f.cryptoFrame.offset, f.cryptoFrame.dataLength)
			case framePadding:
				fmt.Fprintf(&description, "p%d", f.paddingFrame.numPaddingBytes)
			case frameAck:
				description.WriteByte('a')
			case framePing:
				description.WriteByte('g')
			}
		}
		rc.check(fmt.Sprint("C ", offset, " ", n, " ", pad, " ", bit(ack)), description.String())
	}
	rc.run(t, "4c71ac098fda4c44d09959a54b6918e07b65cdc6dd7a6fa5f8d38b27ef48a210")
}

func TestMultiPacketChaos(t *testing.T) {
	random := QuicheRandom{state: [4]uint64{1, 2, 3, 4}}
	q := newQuicFramer()
	k := testPeerFramer(nil)
	cid := connectionID("serverid")
	if err := k.testConnection().installInitialCrypters(cid); err != nil {
		t.Fatal(err)
	}
	k.decrypter[initial] = k.encrypter[initial]
	q.encrypter[initial] = k.encrypter[initial]
	pc := newPacketCreator(cid, q, &random, nil)
	for _, length := range []int{1320, 1350, 1536, 1931, 2457, 3180, 5000} {
		input := make([]byte, length)
		random.insecureRandBytes(input)
		producer := &Session{}
		q.dataProducer = producer
		b := &producer.cryptoStream.substreams[initialData].sendBuffer
		b.saveStreamData(input)
		observer := &sequencerObserver{id: maxQuicStreamID}
		seq := newStreamSequencer(observer)
		pc.prepareTestPacket(initial, 1, 1350)
		// Give the real creator one datagram at a time. Resume the gap only
		// after decoding the previous datagram, as a blocked writer would.
		writer := &creatorWriter{creator: &pc, budget: 1, coalesce: true, collect: true}
		pc.delegate = writer
		n, middle := pc.multiPacketChaosProtect(initial, length, b.streamBytesWritten)
		if n == 0 || n+middle.length() != uint64(length) || middle.lo < 55 || middle.lo > 86 || middle.hi >= b.streamOffset {
			t.Fatal(middle)
		}
		for {
			if writer.budget != 0 || writer.datagram.initialPacket == nil {
				t.Fatal("missing Initial")
			}
			data := make([]byte, 1350)
			if n := pc.serializeCoalescedPacket(&writer.datagram, data); n != len(data) {
				t.Fatalf("coalesced packet length=%d", n)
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
				if f.typ == frameCrypto {
					seq.onCryptoFrame(*f.cryptoFrame)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if middle.empty() {
				break
			}
			writer.datagram.clear()
			writer.budget = 1
			pc.removeSoftMaxPacketLength()
			next := pc.generateRemainingCryptoFrames(initial, middle.hi, 0, middle.lo)
			if next <= middle.lo || next > middle.hi {
				t.Fatal("failed to resume", middle, next)
			}
			middle.lo = next
		}
		output := make([]byte, length)
		if n := seq.readv(output); observer.code != qNoError || n != length || !bytes.Equal(input, output) {
			t.Fatal("corrupt CRYPTO")
		}
	}
}
