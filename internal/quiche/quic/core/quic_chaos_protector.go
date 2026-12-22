// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_chaos_protector.cc in NaiveProxy v154.0.8037.49-5.

package core

type chaosProtector struct {
	packetSize                           int
	cryptoDataLength, cryptoBufferOffset uint64
	level                                encryptionLevel
	remainingPaddingBytes                int32
	frames                               []quicFrame
	framer                               *quicFramer
	random                               *QuicheRandom
}

func newChaosProtector(packetSize int, level encryptionLevel, framer *quicFramer, random *QuicheRandom) chaosProtector {
	return chaosProtector{packetSize: packetSize, level: level, framer: framer, random: random}
}

func (c *chaosProtector) ingestFrames(frames []quicFrame) bool {
	hasCryptoFrame, hasPaddingFrame := false, false
	var maxCryptoData uint64
	for _, frame := range frames {
		if frame.typ == frameCrypto {
			if c.level != frame.cryptoFrame.level {
				return false
			}
			if !hasCryptoFrame {
				c.cryptoDataLength = uint64(frame.cryptoFrame.dataLength)
				c.cryptoBufferOffset = frame.cryptoFrame.offset
				maxCryptoData = c.cryptoBufferOffset + c.cryptoDataLength
			} else {
				c.cryptoBufferOffset = min(c.cryptoBufferOffset, frame.cryptoFrame.offset)
				maxCryptoData = max(maxCryptoData, frame.cryptoFrame.offset+uint64(frame.cryptoFrame.dataLength))
				c.cryptoDataLength = maxCryptoData - c.cryptoBufferOffset
			}
			hasCryptoFrame = true
			c.frames = append(c.frames, frame.cryptoFrame.quicFrame())
			continue
		}
		if frame.typ == framePadding {
			if hasPaddingFrame {
				return false
			}
			hasPaddingFrame = true
			c.remainingPaddingBytes = frame.paddingFrame.numPaddingBytes
			if c.remainingPaddingBytes <= 0 {
				return false
			}
			continue
		}
		c.frames = append(c.frames, copyQuicFrame(frame))
	}
	return hasCryptoFrame && hasPaddingFrame
}

func (c *chaosProtector) buildDataPacket(header *packetHeader, frames []quicFrame, dst []byte) (int, bool) {
	if !c.ingestFrames(frames) {
		return 0, false
	}
	c.splitCryptoFrame()
	c.addPingFrames()
	c.spreadPadding()
	c.reorderFrames()
	return c.buildPacket(header, dst)
}

func (c *chaosProtector) splitCryptoFrame() {
	maxOverhead := getMinCryptoFrameSize(c.cryptoBufferOffset+c.cryptoDataLength, int(c.cryptoDataLength))
	const minAddedCryptoFrames, maxAddedCryptoFrames = 2, 10
	numAddedCryptoFrames := minAddedCryptoFrames + c.random.insecureRandUint64()%(maxAddedCryptoFrames+1-minAddedCryptoFrames)
	for i := uint64(0); i < numAddedCryptoFrames; i++ {
		if c.remainingPaddingBytes < int32(maxOverhead) {
			break
		}
		frameToSplitIndex := c.random.insecureRandUint64() % uint64(len(c.frames))
		if c.frames[frameToSplitIndex].typ != frameCrypto {
			continue
		}
		frameToSplit := c.frames[frameToSplitIndex].cryptoFrame
		if frameToSplit.dataLength <= 1 {
			continue
		}
		frameToSplitOldOverhead := getMinCryptoFrameSize(frameToSplit.offset, int(frameToSplit.dataLength))
		frameToSplitNewDataLength := 1 + uint16(c.random.insecureRandUint64()%uint64(frameToSplit.dataLength-1))
		newFrameDataLength := frameToSplit.dataLength - frameToSplitNewDataLength
		newFrameOffset := frameToSplit.offset + uint64(frameToSplitNewDataLength)
		frameToSplit.dataLength -= newFrameDataLength
		c.frames = append(c.frames, cryptoFrame{level: c.level, offset: newFrameOffset, dataLength: newFrameDataLength}.quicFrame())
		frameToSplitNewOverhead := getMinCryptoFrameSize(frameToSplit.offset, int(frameToSplit.dataLength))
		newFrameOverhead := getMinCryptoFrameSize(newFrameOffset, int(newFrameDataLength))
		c.remainingPaddingBytes -= int32(newFrameOverhead)
		c.remainingPaddingBytes -= int32(frameToSplitNewOverhead)
		c.remainingPaddingBytes += int32(frameToSplitOldOverhead)
	}
}

func (c *chaosProtector) addPingFrames() {
	if c.remainingPaddingBytes == 0 {
		return
	}
	const minAddedPingFrames, maxAddedPingFrames = 2, 10
	numPingFrames := min(minAddedPingFrames+c.random.insecureRandUint64()%(maxAddedPingFrames+1-minAddedPingFrames), uint64(c.remainingPaddingBytes))
	for i := uint64(0); i < numPingFrames; i++ {
		c.frames = append(c.frames, pingFrame{}.quicFrame())
	}
	c.remainingPaddingBytes -= int32(numPingFrames)
}

func (c *chaosProtector) reorderFrames() {
	for i := len(c.frames) - 1; i > 0; i-- {
		j := c.random.insecureRandUint64() % uint64(i+1)
		if c.frames[i].typ != frameAck && c.frames[j].typ != frameAck {
			c.frames[i], c.frames[j] = c.frames[j], c.frames[i]
		}
	}
}

func (c *chaosProtector) spreadPadding() {
	for i := 0; i < len(c.frames); i++ {
		paddingBytes := int32(c.random.insecureRandUint64() % uint64(c.remainingPaddingBytes+1))
		if paddingBytes <= 0 {
			continue
		}
		if c.frames[i].typ == frameAck {
			continue
		}
		c.frames = append(c.frames, quicFrame{})
		copy(c.frames[i+1:], c.frames[i:])
		c.frames[i] = paddingFrame{numPaddingBytes: paddingBytes}.quicFrame()
		i++
		c.remainingPaddingBytes -= paddingBytes
	}
	if c.remainingPaddingBytes > 0 {
		c.frames = append(c.frames, paddingFrame{numPaddingBytes: c.remainingPaddingBytes}.quicFrame())
	}
}

// BuildPacket returns nullopt on a zero length. Both results select the
// ordinary frame builder, so zero is also the absence sentinel in Go.
func (c *chaosProtector) buildPacket(header *packetHeader, dst []byte) (int, bool) {
	length := c.framer.buildDataPacket(header, c.frames, dst[:c.packetSize], c.level)
	if length == 0 {
		return 0, false
	}
	return length, true
}
