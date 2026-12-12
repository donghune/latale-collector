// collector 는 윈도우 PC 용 라테일 캐릭터 정보 수집기다.
//
// 게임 서버 포트(10000~19999)의 TCP 를 연결 첫 바이트부터 듣고 (LaTaleClient 프로세스가
// 소유한 연결만), 게임 통신 단위(wire frame)를 해석·복호화 없이 그대로 설정 파일의
// ingestUrl 로 보낸다. 해석·저장·화면은 서버가 맡는다. 127.0.0.1 에 작은 상태 화면만 연다.
package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/donghune/latale-collector/internal/wincapture"
)

//go:embed web
var webFS embed.FS

type config struct {
	wincapture.RemoteConfig
	ViewerURL string `json:"viewerUrl"`
}

type status struct {
	mu       sync.Mutex
	frames   int64
	s2c, c2s int64
	last     time.Time
	conns    map[string]time.Time
	logs     []string
	capErr   string
}

func (s *status) logf(format string, args ...any) {
	line := time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...)
	fmt.Println(line)
	s.mu.Lock()
	s.logs = append(s.logs, line)
	if len(s.logs) > 200 {
		s.logs = s.logs[len(s.logs)-200:]
	}
	s.mu.Unlock()
}

func (s *status) frame(at time.Time, k wincapture.FlowKey, s2c bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frames++
	if s2c {
		s.s2c++
	} else {
		s.c2s++
	}
	s.last = at
	server := k.Dst
	port := k.DstPort
	if s2c {
		server, port = k.Src, k.SrcPort
	}
	key := fmt.Sprintf("%d.%d.%d.%d:%d", server[0], server[1], server[2], server[3], port)
	if _, ok := s.conns[key]; !ok {
		go s.logf("게임 서버 연결 감지: %s", key)
	}
	s.conns[key] = at
}

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}

func openBrowser(url string) {
	if runtime.GOOS == "windows" {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

func main() {
	port := flag.Int("port", 3077, "상태 화면 포트 (127.0.0.1 전용)")
	cfgPath := flag.String("config", filepath.Join(exeDir(), "collector-config.json"), "전송 설정 파일")
	noBrowser := flag.Bool("no-browser", false, "상태 화면 자동 열기 끔")
	capMode := flag.String("capture", "auto", "수신 방식: auto(Npcap 있으면 Npcap, 없으면 Windows 기본) | npcap | raw")
	dump := flag.String("dump", "", "시험용: 보내지 않고 조립한 frame 을 이 파일에 한 줄씩 쓴다 (설정 파일 불필요)")
	flag.Parse()
	if wincapture.NeedElevation(*capMode) {
		fmt.Println("Npcap 이 없어 Windows 기본 수신을 씁니다. 관리자 권한으로 다시 실행합니다…")
		if wincapture.RelaunchElevated() {
			return
		}
		fmt.Println("관리자 권한 실행이 취소됐습니다. Npcap 을 설치하거나 관리자 권한으로 실행하세요.")
	}

	st := &status{conns: map[string]time.Time{}}
	var cfg config
	b, err := os.ReadFile(*cfgPath)
	if err == nil {
		err = json.Unmarshal(b, &cfg)
	}
	if *dump == "" && (err != nil || cfg.IngestURL == "" || cfg.Token == "") {
		fmt.Println("설정 파일이 없거나 비어 있습니다:", *cfgPath)
		fmt.Println("사이트에서 받은 collector-config.json 을 이 exe 옆에 두고 다시 실행하세요.")
		fmt.Println("엔터를 누르면 닫힙니다.")
		fmt.Scanln()
		os.Exit(1)
	}
	accept, remote := dumpSink(*dump, st)
	if accept == nil {
		rs := wincapture.NewRemoteSink(cfg.RemoteConfig)
		st.logf("보낼 곳: %s (장치 이름 %s)", cfg.IngestURL, rs.Status()["clientId"])
		accept, remote = rs.Accept, rs.Status
	}
	asm := wincapture.NewReassembler(func(at time.Time, k wincapture.FlowKey, s2c bool, raw []byte) {
		st.frame(at, k, s2c)
		accept(at, k, s2c, raw)
	})
	asm.Allow = wincapture.OwnerCheck
	asm.Dropped = func(k wincapture.FlowKey, s2c bool) {
		st.logf("라테일이 아닌 프로그램의 연결이라 보내지 않음: %d.%d.%d.%d:%d → %d.%d.%d.%d:%d",
			k.Src[0], k.Src[1], k.Src[2], k.Src[3], k.SrcPort, k.Dst[0], k.Dst[1], k.Dst[2], k.Dst[3], k.DstPort)
	}
	filter := fmt.Sprintf("tcp portrange %d-%d", wincapture.PortLow, wincapture.PortHigh)
	if err := wincapture.StartCapture(*capMode, filter, asm.Handle, st.logf); err != nil {
		st.capErr = err.Error()
		st.logf("캡처 시작 실패: %v", err)
	}

	mux := http.NewServeMux()
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		conns := []map[string]any{}
		for k, v := range st.conns {
			conns = append(conns, map[string]any{"server": k, "last": v})
		}
		body := map[string]any{"frames": st.frames, "s2c": st.s2c, "c2s": st.c2s, "last": st.last, "connections": conns,
			"logs": append([]string(nil), st.logs...), "captureError": st.capErr, "remote": remote(), "viewerUrl": cfg.ViewerURL}
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(body)
	})
	guard := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i]
		}
		if host != "127.0.0.1" && host != "localhost" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("상태 화면 시작 실패 (%s): %v", addr, err)
	}
	url := "http://" + addr + "/"
	fmt.Println("라테일 수집기 상태 화면:", url)
	fmt.Println("이 창을 닫으면 수집이 멈춥니다.")
	if !*noBrowser {
		go func() { time.Sleep(500 * time.Millisecond); openBrowser(url) }()
	}
	log.Fatal(http.Serve(ln, guard))
}

// dumpSink 은 -dump 시험용: 보내지 않고 "시각 방향 서버 길이 hex" 를 한 줄씩 쓴다.
func dumpSink(path string, st *status) (func(time.Time, wincapture.FlowKey, bool, []byte), func() map[string]any) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Create(path)
	if err != nil {
		log.Fatalf("dump 파일 열기 실패: %v", err)
	}
	st.logf("시험 모드: 보내지 않고 %s 에 기록합니다", path)
	var mu sync.Mutex
	n := 0
	return func(at time.Time, k wincapture.FlowKey, s2c bool, raw []byte) {
			mu.Lock()
			defer mu.Unlock()
			dir, server, port := "C>S", k.Dst, k.DstPort
			if s2c {
				dir, server, port = "S>C", k.Src, k.SrcPort
			}
			fmt.Fprintf(f, "%d %s %d.%d.%d.%d:%d %d %x\n", at.UnixMilli(), dir, server[0], server[1], server[2], server[3], port, len(raw), raw)
			n++
		}, func() map[string]any {
			mu.Lock()
			defer mu.Unlock()
			return map[string]any{"dump": path, "written": n}
		}
}
