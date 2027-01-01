package bpf

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The blocklist is stored in three layers, described in docs/design/cidr-feeds.md
// (sections 5.8 and 5.9): bitmaps that let clean packets skip the lookup, hash tables
// for single IPv4 addresses and IPv6 /64s, and prefix maps for everything else.
//
// The one rule that matters for safety: an entry in a hash table or prefix map must
// ALWAYS have its bits set. A missing bit would let blocked traffic through, while a
// leftover bit only costs time. So bits are set before an entry is added, and they are
// cleared only by rebuilding whole bitmaps from the entries, with every other writer
// locked out.

const (
	bitmapBits  = 24
	bitmapWords = 1 << (bitmapBits - 6)
	bitmapBytes = bitmapWords * 8
)

// bitmap is 2^24 bits. The data plane reads it while we write, so live bitmaps are
// only changed with atomic operations.
type bitmap []uint64

func (b bitmap) set(bit uint32) { atomic.OrUint64(&b[bit>>6], 1<<(bit&63)) }

func (b bitmap) has(bit uint32) bool { return atomic.LoadUint64(&b[bit>>6])>>(bit&63)&1 == 1 }

// setRun sets n consecutive bits, whole words at a time where it can.
func (b bitmap) setRun(first, n uint32) {
	for n > 0 {
		if first&63 == 0 && n >= 64 {
			atomic.StoreUint64(&b[first>>6], ^uint64(0))
			first, n = first+64, n-64
			continue
		}
		b.set(first)
		first, n = first+1, n-1
	}
}

// bitmaps groups the three bitmaps with the hash multiplier that indexes the IPv6 ones.
type bitmaps struct {
	v4      bitmap // one bit per IPv4 /24
	v6Range bitmap // one bit per hashed IPv6 /32: ranges shorter than /64
	v6Net64 bitmap // one bit per hashed IPv6 /64: entries of /64 and longer
	mul     uint64
}

// hashBit maps a key to a bit position. It must match blocked6() in the BPF program.
func hashBit(key, mul uint64) uint32 { return uint32(key * mul >> (64 - bitmapBits)) }

// mark sets every bit that a packet from p could test. p must be masked.
func (b *bitmaps) mark(p netip.Prefix) {
	if p.Addr().Is4() {
		a := p.Addr().As4()
		n := uint32(1)
		if p.Bits() < 24 {
			n = 1 << (24 - p.Bits())
		}
		b.v4.setRun(binary.BigEndian.Uint32(a[:])>>8, n)
		return
	}
	a := p.Addr().As16()
	hi := binary.BigEndian.Uint64(a[:8])
	switch {
	case p.Bits() >= 64:
		b.v6Net64.set(hashBit(hi, b.mul))
	case p.Bits() >= 32:
		b.v6Range.set(hashBit(hi>>32, b.mul))
	case p.Bits() >= 16:
		for i := uint64(0); i < 1<<(32-p.Bits()); i++ {
			b.v6Range.set(hashBit(hi>>32+i, b.mul))
		}
	default: // wider than /16: covers so many /32s that marking everything is simpler
		b.v6Range.setRun(0, 1<<bitmapBits)
	}
}

// blocklist is this process's access to the bitmaps and to the writer lock.
// No pointer-to-struct fields here: LoadAndAssign walks into this struct looking for maps
// and rejects nil ones.
type blocklist struct {
	mu     sync.Mutex // writers in this process
	shared bool       // lockFD is open
	lockFD int        // the pin directory: flock on it excludes writers in other processes
	live   bitmaps
	mem    [][]byte // mmap regions behind live
}

// randomMultiplier picks the odd multiplier of the IPv6 bitmap hash. With a random odd
// multiplier, any two networks share a bit with probability at most 2^-23.
func randomMultiplier() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("random multiplier: %w", err)
	}
	return binary.NativeEndian.Uint64(b[:]) | 1, nil
}

// openBlocklist maps the bitmaps into this process. dir is the pin directory, or "" for
// maps that are not pinned yet and so cannot have another writer.
func (o *Objects) openBlocklist(dir string) error {
	var meta blockMeta
	if err := o.BlockMeta.Lookup(uint32(0), &meta); err != nil {
		return fmt.Errorf("block_meta: %w", err)
	}
	o.bl.live.mul = meta.Mul
	for _, x := range []struct {
		m   *ebpf.Map
		dst *bitmap
	}{{o.Block4Bits, &o.bl.live.v4}, {o.Block6Rng, &o.bl.live.v6Range}, {o.Block6B64, &o.bl.live.v6Net64}} {
		mem, err := unix.Mmap(x.m.FD(), 0, bitmapBytes, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			return fmt.Errorf("mmap blocklist bitmap: %w", err)
		}
		o.bl.mem = append(o.bl.mem, mem)
		*x.dst = unsafe.Slice((*uint64)(unsafe.Pointer(&mem[0])), bitmapWords)
	}
	if dir == "" {
		return nil
	}
	return o.bl.openLock(dir)
}

// openLock starts sharing the writer lock with other processes. The lock is an flock on
// the pin directory itself: the daemon and the CLI both have it, it needs no extra file
// (the systemd sandbox leaves few writable places), and the kernel drops it if the
// holder dies.
func (b *blocklist) openLock(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("blocklist lock: %w", err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lockFD, b.shared = fd, true
	return nil
}

// close unmaps the bitmaps. Later changes fail with an error instead of crashing.
func (b *blocklist) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.mem {
		_ = unix.Munmap(m)
	}
	b.mem = nil
	if b.shared {
		_ = unix.Close(b.lockFD)
		b.shared = false
	}
}

// locked runs fn while no other thread or process can change the blocklist.
func (b *blocklist) locked(fn func() error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.mem == nil {
		return errors.New("blocklist is closed")
	}
	if b.shared {
		for {
			err := unix.Flock(b.lockFD, unix.LOCK_EX)
			if err == nil {
				break
			}
			if !errors.Is(err, unix.EINTR) {
				return fmt.Errorf("blocklist lock: %w", err)
			}
		}
		defer unix.Flock(b.lockFD, unix.LOCK_UN)
	}
	return fn()
}

// blockTable returns the map and key that hold an exact blocklist entry.
func (o *Objects) blockTable(p netip.Prefix) (*ebpf.Map, any) {
	switch {
	case p.Addr().Is4() && p.Bits() == 32:
		return o.Block4Host, p.Addr().As4()
	case p.Addr().Is6() && p.Bits() == 64:
		a := p.Addr().As16()
		return o.Block664, [8]byte(a[:8])
	}
	return prefixMap(o, "block", p.Addr().Is6()), lpmKey(p)
}

func (o *Objects) setDirty(d uint32) error {
	return o.BlockMeta.Put(uint32(0), blockMeta{Mul: o.bl.live.mul, Dirty: d})
}

// putBlock adds or replaces one entry: bits first, then the entry.
func (o *Objects) putBlock(p netip.Prefix, v LPMVal) error {
	return o.bl.locked(func() error {
		o.bl.live.mark(p)
		m, k := o.blockTable(p)
		if err := m.Put(k, v); err != nil {
			_ = o.setDirty(1) // the bits we set may now be leftovers
			return err
		}
		return nil
	})
}

// delBlock removes one entry. Its bits stay until the next sweep, because other entries
// may share them.
func (o *Objects) delBlock(p netip.Prefix) error {
	return o.bl.locked(func() error { return o.delBlockLocked(p) })
}

func (o *Objects) delBlockLocked(p netip.Prefix) error {
	m, k := o.blockTable(p)
	if err := m.Delete(k); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return err
	}
	return o.setDirty(1)
}

// listBlockHashes appends the entries of both hash tables to out.
func (o *Objects) listBlockHashes(out []PrefixEntry, now uint64) ([]PrefixEntry, error) {
	var v LPMVal
	var k4 [4]byte
	it := o.Block4Host.Iterate()
	for it.Next(&k4, &v) {
		out = append(out, mkEntry(netip.PrefixFrom(netip.AddrFrom4(k4), 32), v, now))
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	var k6 [8]byte
	it = o.Block664.Iterate()
	for it.Next(&k6, &v) {
		var a [16]byte
		copy(a[:], k6[:])
		out = append(out, mkEntry(netip.PrefixFrom(netip.AddrFrom16(a), 64), v, now))
	}
	if err := it.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// SweepBlocklist deletes expired entries and clears leftover bits. This is housekeeping:
// the data plane already ignores expired entries, and a leftover bit only costs time.
// It holds the writer lock throughout, so nobody can add an entry that the rebuilt
// bitmaps would miss, or renew one that is about to be deleted as expired.
func (o *Objects) SweepBlocklist() (int, error) {
	n := 0
	err := o.bl.locked(func() error {
		es, err := o.ListPrefixes("block")
		if err != nil {
			return err
		}
		var delErr error
		keep := es[:0]
		for _, e := range es {
			if e.Expired {
				if err := o.delBlockLocked(e.Prefix); err == nil {
					n++
					continue
				} else {
					delErr = err
				}
			}
			keep = append(keep, e)
		}
		var meta blockMeta
		if err := o.BlockMeta.Lookup(uint32(0), &meta); err != nil {
			return err
		}
		if meta.Dirty == 0 {
			return delErr
		}
		o.rebuildBitmaps(keep)
		return errors.Join(delErr, o.setDirty(0))
	})
	return n, err
}

// rebuildBitmaps replaces the live bitmaps with exactly the bits that es needs. Every
// word goes straight from its old value to its new one, and both contain the bits of
// every entry, so the data plane never sees one missing.
func (o *Objects) rebuildBitmaps(es []PrefixEntry) {
	fresh := bitmaps{v4: make(bitmap, bitmapWords), v6Range: make(bitmap, bitmapWords),
		v6Net64: make(bitmap, bitmapWords), mul: o.bl.live.mul}
	for _, e := range es {
		fresh.mark(e.Prefix)
	}
	for _, x := range [][2]bitmap{{o.bl.live.v4, fresh.v4}, {o.bl.live.v6Range, fresh.v6Range}, {o.bl.live.v6Net64, fresh.v6Net64}} {
		for i, w := range x[1] {
			if x[0][i] != w {
				atomic.StoreUint64(&x[0][i], w)
			}
		}
	}
}
