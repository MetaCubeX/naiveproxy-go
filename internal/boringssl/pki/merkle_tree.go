// Copyright 2025 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/merkle_tree.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"crypto/sha256"
	"crypto/subtle"
)

type Subtree struct{ Start, End uint64 }

func (s Subtree) Less(t Subtree) bool {
	return s.Start < t.Start || s.Start == t.Start && s.End < t.End
}

func (s Subtree) Size() uint64 { return s.End - s.Start }

func (s Subtree) Split() uint64 {
	n := s.Size()
	if n < 2 {
		return s.End
	}
	k := pow2Smaller(n)
	return s.Start + k
}

func (s Subtree) Left() Subtree  { return Subtree{s.Start, s.Split()} }
func (s Subtree) Right() Subtree { return Subtree{s.Split(), s.End} }

func (s Subtree) IsValid() bool {
	if s.Start >= s.End {
		return false
	}
	n := s.Size()
	k := s.Start & (^s.Start + 1)
	return s.Start == 0 || n <= k
}

func (s Subtree) Contains(i uint64) bool         { return s.Start <= i && i < s.End }
func (s Subtree) ContainsSubtree(t Subtree) bool { return s.Start <= t.Start && t.End <= s.End }

func pow2Smaller(n uint64) uint64 {
	n--
	n |= n >> 1
	n |= n >> 2
	n |= n >> 4
	n |= n >> 8
	n |= n >> 16
	n |= n >> 32
	return (n >> 1) + 1
}

type TreeHash [sha256.Size]byte

func nextProofHash(proof *[]byte) *TreeHash {
	if len(*proof) < sha256.Size {
		return nil
	}
	ret := (*TreeHash)(*proof)
	*proof = (*proof)[sha256.Size:]
	return ret
}

func trailingOnes(n uint64) int {
	count := 0
	for n&1 != 0 {
		n >>= 1
		count++
	}
	return count
}

func HashNode(left, right TreeHash) TreeHash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left[:])
	h.Write(right[:])
	var out TreeHash
	h.Sum(out[:0])
	return out
}

func HashLeaf(entry []byte) TreeHash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(entry)
	var out TreeHash
	h.Sum(out[:0])
	return out
}

func EvaluateMerkleSubtreeConsistencyProof(n uint64, subtree Subtree, proof []byte, nodeHash TreeHash) *TreeHash {
	if !subtree.IsValid() || n < subtree.End {
		return nil
	}
	fn, sn, tn := subtree.Start, subtree.End-1, n-1
	if sn == tn {
		for fn != sn {
			fn >>= 1
			sn >>= 1
			tn >>= 1
		}
	} else {
		for fn != sn && sn&1 == 1 {
			fn >>= 1
			sn >>= 1
			tn >>= 1
		}
	}
	var computedNodeHash, computedRootHash TreeHash
	if fn == sn {
		computedNodeHash, computedRootHash = nodeHash, nodeHash
	} else {
		firstHash := nextProofHash(&proof)
		if firstHash == nil {
			return nil
		}
		computedNodeHash, computedRootHash = *firstHash, *firstHash
	}
	for len(proof) > 0 {
		p := nextProofHash(&proof)
		if p == nil {
			return nil
		}
		if tn == 0 {
			return nil
		}
		if sn&1 == 1 || sn == tn {
			if fn < sn {
				computedNodeHash = HashNode(*p, computedNodeHash)
			}
			computedRootHash = HashNode(*p, computedRootHash)
			for sn&1 == 0 {
				fn >>= 1
				sn >>= 1
				tn >>= 1
			}
		} else {
			computedRootHash = HashNode(computedRootHash, *p)
		}
		fn >>= 1
		sn >>= 1
		tn >>= 1
	}
	if tn != 0 {
		return nil
	}
	if subtle.ConstantTimeCompare(computedNodeHash[:], nodeHash[:]) != 1 {
		return nil
	}
	return &computedRootHash
}

func EvaluateMerkleSubtreeInclusionProof(proof []byte, index uint64, entryHash TreeHash, subtree Subtree) *TreeHash {
	if !subtree.IsValid() || !subtree.Contains(index) {
		return nil
	}
	index -= subtree.Start
	return EvaluateMerkleSubtreeConsistencyProof(subtree.Size(), Subtree{index, index + 1}, proof, entryHash)
}

type MerkleTreeInMemory struct{ levels [][]TreeHash }

func (t *MerkleTreeInMemory) SubtreeHash(subtree Subtree) TreeHash {
	if !subtree.IsValid() || subtree.End > t.Size() {
		panic("invalid subtree")
	}
	start, last := subtree.Start, subtree.End-1
	level := trailingOnes(last - start)
	start >>= level
	last >>= level
	ret := t.GetNode(level, last)
	for start < last {
		if last&1 != 0 {
			ret = HashNode(t.GetNode(level, last-1), ret)
		}
		level++
		start >>= 1
		last >>= 1
	}
	return ret
}

func (t *MerkleTreeInMemory) SubtreeInclusionProof(index uint64, subtree Subtree) []byte {
	if !subtree.IsValid() || subtree.End > t.Size() || !subtree.Contains(index) {
		panic("invalid inclusion proof input")
	}
	var proof []byte
	start, last := subtree.Start, subtree.End-1
	level := 0
	for start < last {
		neighbor := index ^ 1
		if neighbor < last {
			h := t.GetNode(level, neighbor)
			proof = append(proof, h[:]...)
		} else if neighbor == last {
			h := t.SubtreeHash(Subtree{last << level, subtree.End})
			proof = append(proof, h[:]...)
		}
		level++
		start >>= 1
		index >>= 1
		last >>= 1
	}
	return proof
}

func NewMerkleTreeInMemory(entries [][]byte) *MerkleTreeInMemory {
	level := make([]TreeHash, len(entries))
	for i := range entries {
		level[i] = HashLeaf(entries[i])
	}
	tree := &MerkleTreeInMemory{levels: [][]TreeHash{level}}
	tree.updateLevels()
	return tree
}

func (t *MerkleTreeInMemory) Size() uint64                             { return uint64(len(t.levels[0])) }
func (t *MerkleTreeInMemory) GetNode(level int, index uint64) TreeHash { return t.levels[level][index] }

func (t *MerkleTreeInMemory) Append(entry []byte) {
	t.levels[0] = append(t.levels[0], HashLeaf(entry))
	t.updateLevels()
}

func (t *MerkleTreeInMemory) updateLevels() {
	for level, n := 1, int(t.Size())/2; n != 0; level, n = level+1, n/2 {
		if level == len(t.levels) {
			t.levels = append(t.levels, make([]TreeHash, 0, n))
		}
		for len(t.levels[level]) < n {
			i := len(t.levels[level])
			h := HashNode(t.levels[level-1][2*i], t.levels[level-1][2*i+1])
			t.levels[level] = append(t.levels[level], h)
		}
	}
}
