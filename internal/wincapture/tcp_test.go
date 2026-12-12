package wincapture

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"os"
	"testing"
	"time"
)

// 실제 프레임(LATALE_FRAMES: u32 길이 + 프레임 반복)을 무작위 조각으로 이어 붙여 넣고,
// 중간에 캡처 구멍을 낸 뒤에도 원래 프레임만 그대로 나오는지(가짜 프레임 없음) 본다.
// 수집기는 게임 암호 키 없이 머리 구조만으로 프레임을 나눈다.
func TestReassembleWithoutKey(t *testing.T) {
	path := os.Getenv("LATALE_FRAMES")
	if path == "" {
		t.Skip("LATALE_FRAMES 없음")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var frames [][]byte
	for o := 0; o+4 <= len(data); {
		n := int(binary.LittleEndian.Uint32(data[o:]))
		frames = append(frames, data[o+4:o+4+n])
		o += 4 + n
	}
	// 연결 첫 서버 인사 패킷(번호 100, 10바이트): 경계로만 쓰고 내보내지 않아야 한다.
	stream := []byte{10, 0, 0, 0, 100, 0, 0, 0, 0, 0}
	known := map[string]bool{}
	for _, f := range frames {
		stream = append(stream, f...)
		known[string(f)] = true
	}
	lost, allHoles := 0, 0
	for trial := 0; trial < 200; trial++ {
		rng := rand.New(rand.NewSource(int64(trial)))
		var got [][]byte
		r := NewReassembler(func(_ time.Time, _ FlowKey, _ bool, raw []byte) { got = append(got, raw) })
		st := &flowState{}
		holes := 0
		var seq uint32
		for o := 0; o < len(stream); {
			n := 1 + rng.Intn(3000)
			if o+n > len(stream) {
				n = len(stream) - o
			}
			if rng.Intn(30) == 0 { // 캡처 구멍: 이 조각을 잃어버림
				holes++
			} else {
				r.consume(st, FlowKey{}, time.Now(), true, stream[o:o+n], seq)
			}
			o += n
			seq += uint32(n)
		}
		bad := 0
		for _, g := range got {
			if !known[string(g)] {
				bad++
			}
		}
		if bad > 0 {
			t.Errorf("trial %d: 구멍 %d개, 나온 프레임 %d/%d 중 원본에 없는 프레임 %d개", trial, holes, len(got), len(frames), bad)
		}
		if holes == 0 && !bytes.Equal(bytes.Join(got, nil), stream[10:]) {
			t.Errorf("trial %d: 구멍 없이도 원본과 다름", trial)
		}
		lost += len(frames) - len(got)
		allHoles += holes
	}
	t.Logf("200회: 구멍 %d개, 잃은 프레임 %d개 (구멍당 %.1f)", allHoles, lost, float64(lost)/float64(max(allHoles, 1)))
}
