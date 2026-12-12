package wincapture

// TCP 재조립과 라테일 wire frame 분리 (프레임 머리: u16 길이 + u16 암호화 여부).

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	PortLow  = 10000
	PortHigh = 19999
	maxBuf   = 1 << 20
)

type FlowKey struct {
	Src, Dst         [4]byte
	SrcPort, DstPort uint16
}

type flowState struct {
	next    uint32
	hasNext bool
	buf     []byte
	seen    time.Time
	synced  bool // 프레임 경계를 확인한 상태 (처음과 캡처 구멍 뒤에는 false)
	// 소유 프로세스 확인 전 프레임은 held 에 잡아 두고, 확인되면 내보내거나 버린다.
	decided, allowed bool
	checkedAt        time.Time
	checks           int
	held             []heldFrame
}

type heldFrame struct {
	at  time.Time
	raw []byte
}

type Reassembler struct {
	mu    sync.Mutex
	flows map[FlowKey]*flowState
	emit  func(at time.Time, k FlowKey, serverToClient bool, raw []byte)
	// Allow 는 연결마다 소유 프로세스를 확인한다 (nil 이면 모두 허용).
	Allow   func(k FlowKey, s2c bool) (decided, allowed bool)
	Dropped func(k FlowKey, s2c bool) // 라테일이 아닌 연결로 판정됐을 때 한 번 호출
}

func NewReassembler(emit func(time.Time, FlowKey, bool, []byte)) *Reassembler {
	return &Reassembler{flows: map[FlowKey]*flowState{}, emit: emit}
}

// handle 은 캡처된 링크 계층 패킷 하나를 받는다.
func (r *Reassembler) Handle(at time.Time, data []byte, link int) {
	ip := linkPayload(data, link)
	if len(ip) < 20 || ip[0]>>4 != 4 || ip[9] != 6 {
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(ip[2:]))
	if total > len(ip) || total < ihl+20 {
		total = len(ip)
	}
	if ihl < 20 || total < ihl+20 {
		return
	}
	tcp := ip[ihl:total]
	off := int(tcp[12]>>4) * 4
	if off < 20 || off > len(tcp) {
		return
	}
	var k FlowKey
	copy(k.Src[:], ip[12:16])
	copy(k.Dst[:], ip[16:20])
	k.SrcPort = binary.BigEndian.Uint16(tcp)
	k.DstPort = binary.BigEndian.Uint16(tcp[2:])
	seq := binary.BigEndian.Uint32(tcp[4:])
	flags := tcp[13]
	payload := tcp[off:]
	serverToClient := inRange(k.SrcPort)
	if !serverToClient && !inRange(k.DstPort) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.flows[k]
	if flags&0x02 != 0 { // SYN: 새 연결
		st = &flowState{next: seq + 1, hasNext: true, seen: at}
		r.flows[k] = st
		return
	}
	if flags&0x05 != 0 { // FIN/RST
		if st != nil {
			r.consume(st, k, at, serverToClient, payload, seq)
		}
		delete(r.flows, k)
		return
	}
	if len(payload) == 0 {
		return
	}
	if st == nil {
		st = &flowState{seen: at}
		r.flows[k] = st
		r.gc(at)
	}
	r.consume(st, k, at, serverToClient, payload, seq)
}

func inRange(p uint16) bool { return p >= PortLow && p <= PortHigh }

func (r *Reassembler) gc(now time.Time) {
	for k, s := range r.flows {
		if now.Sub(s.seen) > 10*time.Minute {
			delete(r.flows, k)
		}
	}
}

func linkPayload(d []byte, link int) []byte {
	switch link {
	case 1: // Ethernet
		if len(d) < 14 {
			return nil
		}
		et, o := binary.BigEndian.Uint16(d[12:]), 14
		for et == 0x8100 && len(d) >= o+4 {
			et, o = binary.BigEndian.Uint16(d[o+2:]), o+4
		}
		if et != 0x0800 {
			return nil
		}
		return d[o:]
	case 0, 108: // Npcap loopback (4바이트 주소 체계)
		if len(d) < 4 {
			return nil
		}
		return d[4:]
	case 12, 101: // raw IP
		return d
	}
	return nil
}

func plausible(id uint32) bool { return id >= 190_000_000 && id <= 210_000_000 }

// hello 는 연결 첫 서버 인사 패킷(평문, 번호 100, 10바이트)이다. 경계로는 인정하고 내보내지는 않는다.
func hello(b []byte) bool {
	return len(b) >= 8 && binary.LittleEndian.Uint16(b) == 10 && binary.LittleEndian.Uint32(b[4:]) == 100
}

// headOK 는 프레임 머리가 그럴듯한지 본다. 평문(key 0)은 패킷 번호 범위를 보고,
// 암호화된 본문(key 1)은 통과시킨다. 게임 암호 키는 배포하는 수집기에 넣지 않는다:
// 패킷 번호 확인·복호화는 서버가 한다.
func headOK(b []byte, key uint16) bool {
	return key == 1 || plausible(binary.LittleEndian.Uint32(b[4:8]))
}

// chain 은 o 를 프레임 시작으로 보고 길이를 따라 버퍼 끝까지 이어 가 본다.
// 게임 암호 키 없이 경계를 다시 찾는 구조 검사다: 본문에 0 이 많아 머리 하나는 우연히 맞기 쉬우므로,
// 프레임 4개 이상이 빈틈없이 이어져 버퍼 끝(또는 덜 온 마지막 프레임)에 닿아야 맞다고 본다.
// 1 = 맞음, 0 = 아님, -1 = 아직 판단할 만큼 데이터가 없음(기다린다).
func chain(b []byte, o int) int {
	e, steps := o, 0
	for e+4 <= len(b) {
		fl, k := int(binary.LittleEndian.Uint16(b[e:])), binary.LittleEndian.Uint16(b[e+2:])
		if fl < 8 || k > 1 || (k == 0 && e+8 <= len(b) && !plausible(binary.LittleEndian.Uint32(b[e+4:])) && !hello(b[e:])) {
			return 0
		}
		if e+fl > len(b) {
			break
		}
		e += fl
		steps++
	}
	if steps >= 4 {
		return 1
	}
	return -1
}

func (r *Reassembler) consume(st *flowState, k FlowKey, at time.Time, s2c bool, payload []byte, seq uint32) {
	st.seen = at
	if st.hasNext {
		d := int32(seq - st.next)
		if d < 0 {
			overlap := int(-d)
			if overlap >= len(payload) {
				return
			}
			payload = payload[overlap:]
			seq += uint32(overlap)
		} else if d > 0 {
			st.buf, st.synced = st.buf[:0], false // 캡처 구멍: 부분 프레임 폐기 후 재동기화
		}
	}
	st.buf = append(st.buf, payload...)
	st.next, st.hasNext = seq+uint32(len(payload)), true
	if len(st.buf) > maxBuf {
		st.buf = append(st.buf[:0], st.buf[len(st.buf)-7:]...)
	}
	for len(st.buf) >= 8 {
		b := st.buf
		if st.synced {
			n, key := int(binary.LittleEndian.Uint16(b)), binary.LittleEndian.Uint16(b[2:])
			if key <= 1 && n >= 8 && (headOK(b, key) || hello(b)) {
				if n > len(b) {
					break // 프레임이 아직 덜 옴
				}
				rest := len(b) - n
				if rest < 4 || (binary.LittleEndian.Uint16(b[n:]) >= 8 && binary.LittleEndian.Uint16(b[n+2:]) <= 1) {
					raw := append([]byte(nil), b[:n]...)
					st.buf = b[n:]
					if !hello(raw) {
						r.out(st, k, at, s2c, raw)
					}
					continue
				}
			}
			st.synced = false // 경계가 어긋남: 아래에서 다시 찾는다
		}
		// 경계 다시 찾기: 이어지는 프레임이 버퍼 끝까지 맞는 첫 자리. 판단 보류 자리만 있으면 그 자리에서 기다린다.
		found, wait := -1, -1
		for o := 0; o+4 <= len(b); o++ {
			if fl, kk := binary.LittleEndian.Uint16(b[o:]), binary.LittleEndian.Uint16(b[o+2:]); fl < 8 || kk > 1 {
				continue
			}
			switch chain(b, o) {
			case 1:
				found = o
			case -1:
				if wait < 0 {
					wait = o
				}
				continue
			default:
				continue
			}
			break
		}
		if found < 0 {
			if wait >= 0 {
				st.buf = b[wait:]
			} else {
				st.buf = append(st.buf[:0], b[len(b)-7:]...)
			}
			break
		}
		st.buf, st.synced = b[found:], true
	}
	// 버퍼가 슬라이스 앞부분을 계속 붙잡지 않게 작게 유지
	if cap(st.buf) > 4*maxBuf {
		st.buf = append([]byte(nil), st.buf...)
	}
}

// out 은 소유 프로세스가 확인된 연결의 프레임만 내보낸다.
func (r *Reassembler) out(st *flowState, k FlowKey, at time.Time, s2c bool, raw []byte) {
	if r.Allow == nil {
		r.emit(at, k, s2c, raw)
		return
	}
	if !st.decided && (st.checks == 0 || at.Sub(st.checkedAt) >= 300*time.Millisecond) {
		st.checks++
		st.checkedAt = at
		st.decided, st.allowed = r.Allow(k, s2c)
		// TCP 표에서 끝내 못 찾으면 (이미 닫힌 연결 등) 10번째 확인에서 버린다.
		if !st.decided && st.checks >= 10 {
			st.decided, st.allowed = true, false
		}
		if st.decided {
			if st.allowed {
				for _, h := range st.held {
					r.emit(h.at, k, s2c, h.raw)
				}
			} else if r.Dropped != nil {
				r.Dropped(k, s2c)
			}
			st.held = nil
		}
	}
	switch {
	case !st.decided:
		if len(st.held) < 4096 {
			st.held = append(st.held, heldFrame{at, raw})
		}
	case st.allowed:
		r.emit(at, k, s2c, raw)
	}
}
