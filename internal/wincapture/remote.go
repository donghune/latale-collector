package wincapture

// 서버 전송. 설정 파일의 ingestUrl 로 원본 wire frame 을 그대로 보낸다 (배치 32개, 0.25초, 대기열 4096,
// 실패 시 같은 배치를 지수 간격으로 재시도).

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

type RemoteConfig struct {
	IngestURL   string `json:"ingestUrl"`
	Token       string `json:"token"`
	ClientID    string `json:"clientId"`
	ClientLabel string `json:"clientLabel"`
}

func LoadRemoteConfig(path string) (RemoteConfig, error) {
	var c RemoteConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

type remoteFrame struct {
	ConnectionID       string `json:"connectionId"`
	Sequence           int64  `json:"sequence"`
	CapturedAt         string `json:"capturedAt"`
	Direction          string `json:"direction"`
	SourceAddress      string `json:"sourceAddress"`
	DestinationAddress string `json:"destinationAddress"`
	RawBase64          string `json:"rawBase64"`
}

type RemoteSink struct {
	cfg     RemoteConfig
	session string
	queue   chan remoteFrame
	client  *http.Client

	mu                     sync.Mutex
	seq                    int64
	sent, dropped, retries int64
	lastSent               time.Time
	lastErr                string
}

func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func NewRemoteSink(cfg RemoteConfig) *RemoteSink {
	if cfg.ClientID == "" {
		cfg.ClientID, _ = os.Hostname()
	}
	if cfg.ClientLabel == "" {
		cfg.ClientLabel = cfg.ClientID
	}
	r := &RemoteSink{cfg: cfg, session: uuid4(), queue: make(chan remoteFrame, 4096), client: &http.Client{Timeout: 10 * time.Second}}
	go r.run()
	return r
}

func addr(ip [4]byte, port uint16) string {
	return fmt.Sprintf("%d.%d.%d.%d:%d", ip[0], ip[1], ip[2], ip[3], port)
}

// accept 는 캡처 경로를 막지 않는다. 큐가 차면 버리고 센다.
func (r *RemoteSink) Accept(at time.Time, k FlowKey, s2c bool, raw []byte) {
	r.mu.Lock()
	r.seq++
	seq := r.seq
	r.mu.Unlock()
	dir := "C>S"
	if s2c {
		dir = "S>C"
	}
	src, dst := addr(k.Src, k.SrcPort), addr(k.Dst, k.DstPort)
	f := remoteFrame{src + "-" + dst, seq, at.UTC().Format("2006-01-02T15:04:05.000Z"), dir, src, dst, base64.StdEncoding.EncodeToString(raw)}
	select {
	case r.queue <- f:
	default:
		r.mu.Lock()
		r.dropped++
		r.mu.Unlock()
	}
}

func (r *RemoteSink) run() {
	var pending []remoteFrame
	tick := time.NewTicker(250 * time.Millisecond)
	for {
		select {
		case f := <-r.queue:
			pending = append(pending, f)
			if len(pending) < 32 {
				continue
			}
		case <-tick.C:
			if len(pending) == 0 {
				continue
			}
		}
		for backoff := time.Second; ; backoff = min(backoff*2, 30*time.Second) {
			err := r.send(pending)
			r.mu.Lock()
			if err == nil {
				r.sent += int64(len(pending))
				r.lastSent, r.lastErr = time.Now(), ""
				r.mu.Unlock()
				break
			}
			r.retries++
			r.lastErr = err.Error()
			r.mu.Unlock()
			time.Sleep(backoff)
		}
		pending = pending[:0]
	}
}

func (r *RemoteSink) send(frames []remoteFrame) error {
	body, _ := json.Marshal(map[string]any{
		"version": 1, "clientId": r.cfg.ClientID, "clientLabel": r.cfg.ClientLabel,
		"collectorVersion": "latale-collector/1.0.0", "sessionId": r.session, "frames": frames,
	})
	req, err := http.NewRequest(http.MethodPost, r.cfg.IngestURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "latale-collector/0.1.0")
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("서버에 연결하지 못했습니다 (인터넷 연결 확인): %v", err)
	}
	defer resp.Body.Close()
	var res struct {
		Errors []any `json:"errors"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("토큰이 거절됐습니다 (HTTP 401)")
	}
	if resp.StatusCode != http.StatusOK || len(res.Errors) > 0 {
		return fmt.Errorf("서버가 배치를 거절했습니다 (HTTP %d)", resp.StatusCode)
	}
	return nil
}

func (r *RemoteSink) Status() map[string]any {
	if r == nil {
		return map[string]any{"enabled": false}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return map[string]any{"enabled": true, "url": r.cfg.IngestURL, "clientId": r.cfg.ClientID, "session": r.session,
		"sent": r.sent, "dropped": r.dropped, "retries": r.retries, "queued": len(r.queue), "lastSent": r.lastSent, "error": r.lastErr}
}
