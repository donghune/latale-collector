//go:build windows

package wincapture

// Npcap 없이 쓰는 수신: Windows 기본 raw socket + SIO_RCVALL.
// 인터페이스 IPv4 주소마다 소켓 하나를 묶으면 그 주소로 오가는 IP 패킷(보낸 것 포함)이
// IP 헤더부터 들어온다. 관리자 권한이 필요하고, 받는 쪽은 Windows 방화벽 허용 규칙이 있어야 한다.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	sioRcvall     = 0x98000001
	rcvallOn      = 1
	rcvallIPLevel = 3
	firewallRule  = "LaTale Collector (raw capture)"
)

var (
	shell32        = syscall.NewLazyDLL("shell32.dll")
	pIsUserAnAdmin = shell32.NewProc("IsUserAnAdmin")
	pShellExecuteW = shell32.NewProc("ShellExecuteW")
)

func isAdmin() bool {
	r, _, _ := pIsUserAnAdmin.Call()
	return r != 0
}

func npcapAvailable() bool { return loadWpcap() == nil }

// NeedElevation 은 고른 방식이 raw socket 인데 관리자 권한이 아니면 true.
func NeedElevation(mode string) bool {
	return !isAdmin() && (mode == "raw" || (mode == "auto" && !npcapAvailable()))
}

// RelaunchElevated 는 같은 인자로 관리자 권한(UAC) 실행을 요청한다. 성공하면 true: 호출한 쪽은 끝내면 된다.
func RelaunchElevated() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	args := make([]string, 0, len(os.Args)-1)
	for _, a := range os.Args[1:] {
		args = append(args, syscall.EscapeArg(a))
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))
	r, _, _ := pShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(params)), 0, 1)
	return r > 32
}

// ensureFirewall 은 이 exe 의 받기 허용 규칙을 한 번 만든다 (없을 때만).
func ensureFirewall(logf func(string, ...any)) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if exec.Command("netsh", "advfirewall", "firewall", "show", "rule", "name="+firewallRule).Run() == nil {
		return
	}
	out, err := exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name="+firewallRule,
		"dir=in", "action=allow", "program="+exe, "enable=yes", "profile=any").CombinedOutput()
	if err != nil {
		logf("방화벽 허용 규칙을 만들지 못했습니다 (받는 패킷이 막힐 수 있음): %v %s", err, strings.TrimSpace(string(out)))
		return
	}
	logf("방화벽 허용 규칙을 만들었습니다: %s", firewallRule)
}

func localIPv4() []net.IP {
	var out []net.IP
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if v4 := n.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() {
					out = append(out, v4)
				}
			}
		}
	}
	return out
}

func openRaw(ip net.IP) (syscall.Handle, error) {
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return 0, fmt.Errorf("raw socket 열기 실패(관리자 권한 필요): %w", err)
	}
	sa := &syscall.SockaddrInet4{}
	copy(sa.Addr[:], ip)
	if err := syscall.Bind(s, sa); err != nil {
		syscall.Closesocket(s)
		return 0, fmt.Errorf("주소 묶기 실패: %w", err)
	}
	var ret uint32
	for _, v := range []uint32{rcvallIPLevel, rcvallOn} {
		in := v
		if err = syscall.WSAIoctl(s, sioRcvall, (*byte)(unsafe.Pointer(&in)), 4, nil, 0, &ret, nil, 0); err == nil {
			return s, nil
		}
	}
	syscall.Closesocket(s)
	return 0, fmt.Errorf("SIO_RCVALL 실패: %w", err)
}

func rawLoop(s syscall.Handle, ip string, sink func(time.Time, []byte, int), logf func(string, ...any), done func()) {
	defer done()
	buf := make([]byte, 65536)
	for {
		wb := syscall.WSABuf{Len: uint32(len(buf)), Buf: &buf[0]}
		var n, flags uint32
		if err := syscall.WSARecv(s, &wb, 1, &n, &flags, nil, nil); err != nil {
			if errors.Is(err, syscall.Errno(10040)) { // WSAEMSGSIZE: 잘린 패킷은 건너뛴다
				continue
			}
			logf("raw 수신 중단 %s: %v", ip, err)
			syscall.Closesocket(s)
			return
		}
		if n == 0 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		sink(time.Now(), pkt, 12) // raw IP
	}
}

// startRaw 는 지금 있는 IPv4 주소마다 수신을 열고, 30초마다 새 주소(와이파이 재연결·VPN)를 확인한다.
func startRaw(sink func(time.Time, []byte, int), logf func(string, ...any)) error {
	if !isAdmin() {
		return errors.New("Npcap 이 없어 Windows 기본 수신을 쓰려면 관리자 권한으로 실행해야 합니다")
	}
	ensureFirewall(logf)
	var mu sync.Mutex
	open := map[string]bool{}
	scan := func() int {
		n := 0
		for _, ip := range localIPv4() {
			key := ip.String()
			mu.Lock()
			busy := open[key]
			mu.Unlock()
			if busy {
				continue
			}
			s, err := openRaw(ip)
			if err != nil {
				logf("수신 열기 실패 %s: %v", key, err)
				continue
			}
			mu.Lock()
			open[key] = true
			mu.Unlock()
			n++
			logf("Windows 기본 수신 시작: %s", key)
			go rawLoop(s, key, sink, logf, func() { mu.Lock(); delete(open, key); mu.Unlock() })
		}
		return n
	}
	if scan() == 0 {
		return errors.New("수신할 네트워크 주소가 없습니다")
	}
	go func() {
		for range time.Tick(30 * time.Second) {
			scan()
		}
	}()
	return nil
}
