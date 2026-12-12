//go:build windows

package wincapture

// Npcap 의 wpcap.dll 을 cgo 없이 syscall 로 직접 불러 쓴다. Npcap 이 없으면
// raw_windows.go 의 Windows 기본 수신을 쓴다. 그래서 exe 하나만 복사하면 된다.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	setDllDirectoryW = kernel32.NewProc("SetDllDirectoryW")
	wpcap            *syscall.LazyDLL
	pFindAllDevs     *syscall.LazyProc
	pFreeAllDevs     *syscall.LazyProc
	pOpenLive        *syscall.LazyProc
	pCompile         *syscall.LazyProc
	pSetFilter       *syscall.LazyProc
	pFreeCode        *syscall.LazyProc
	pNextEx          *syscall.LazyProc
	pGetErr          *syscall.LazyProc
	pDatalink        *syscall.LazyProc
)

func loadWpcap() error {
	dir := filepath.Join(os.Getenv("SystemRoot"), "System32", "Npcap")
	if p, err := syscall.UTF16PtrFromString(dir); err == nil {
		setDllDirectoryW.Call(uintptr(unsafe.Pointer(p)))
	}
	wpcap = syscall.NewLazyDLL("wpcap.dll")
	if err := wpcap.Load(); err != nil {
		return fmt.Errorf("Npcap(wpcap.dll)을 찾지 못했습니다. https://npcap.com 에서 Npcap 을 설치하세요: %w", err)
	}
	pFindAllDevs = wpcap.NewProc("pcap_findalldevs")
	pFreeAllDevs = wpcap.NewProc("pcap_freealldevs")
	pOpenLive = wpcap.NewProc("pcap_open_live")
	pCompile = wpcap.NewProc("pcap_compile")
	pSetFilter = wpcap.NewProc("pcap_setfilter")
	pFreeCode = wpcap.NewProc("pcap_freecode")
	pNextEx = wpcap.NewProc("pcap_next_ex")
	pGetErr = wpcap.NewProc("pcap_geterr")
	pDatalink = wpcap.NewProc("pcap_datalink")
	return nil
}

type pcapIf struct {
	next        *pcapIf
	name        *byte
	description *byte
	addresses   uintptr
	flags       uint32
}

type pcapPkthdr struct { // Windows: struct timeval 은 long(32비트) 두 개
	sec    int32
	usec   int32
	caplen uint32
	length uint32
}

type bpfProgram struct {
	length uint32
	insns  uintptr
}

func cstr(p *byte) string {
	if p == nil {
		return ""
	}
	var b []byte
	for i := uintptr(0); ; i++ {
		c := *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

type device struct{ name, desc string }

func listDevices() ([]device, error) {
	var all *pcapIf
	errbuf := make([]byte, 512)
	r, _, _ := pFindAllDevs.Call(uintptr(unsafe.Pointer(&all)), uintptr(unsafe.Pointer(&errbuf[0])))
	if int32(r) != 0 {
		return nil, errors.New(cstr(&errbuf[0]))
	}
	defer pFreeAllDevs.Call(uintptr(unsafe.Pointer(all)))
	var out []device
	for d := all; d != nil; d = d.next {
		out = append(out, device{cstr(d.name), cstr(d.description)})
	}
	return out, nil
}

// StartCapture 는 라테일 게임 서버 포트 대역을 듣는다.
// mode: npcap(Npcap 필수) | raw(Windows 기본 raw socket) | auto(Npcap 이 있으면 Npcap, 없으면 raw).
func StartCapture(mode, filter string, sink func(at time.Time, data []byte, linkType int), logf func(string, ...any)) error {
	if mode == "raw" {
		return startRaw(sink, logf)
	}
	if err := loadWpcap(); err != nil {
		if mode == "auto" {
			logf("Npcap 이 없어 Windows 기본 수신(raw socket)으로 캡처합니다")
			return startRaw(sink, logf)
		}
		return err
	}
	devs, err := listDevices()
	if err != nil {
		return err
	}
	opened := 0
	for _, d := range devs {
		h, err := openDevice(d.name, filter)
		if err != nil {
			logf("장치 열기 실패 %s (%s): %v", d.desc, d.name, err)
			continue
		}
		link, _, _ := pDatalink.Call(h)
		opened++
		go loop(h, int(link), sink, logf, d.desc)
	}
	if opened == 0 {
		return errors.New("열 수 있는 네트워크 장치가 없습니다 (관리자 권한 또는 Npcap 설치 확인)")
	}
	logf("네트워크 장치 %d개에서 캡처 시작 (필터: %s)", opened, filter)
	return nil
}

func openDevice(name, filter string) (uintptr, error) {
	cname := append([]byte(name), 0)
	errbuf := make([]byte, 512)
	h, _, _ := pOpenLive.Call(uintptr(unsafe.Pointer(&cname[0])), 262144, 0, 200, uintptr(unsafe.Pointer(&errbuf[0])))
	if h == 0 {
		return 0, errors.New(cstr(&errbuf[0]))
	}
	var prog bpfProgram
	cf := append([]byte(filter), 0)
	r, _, _ := pCompile.Call(h, uintptr(unsafe.Pointer(&prog)), uintptr(unsafe.Pointer(&cf[0])), 1, 0xffffffff)
	if int32(r) != 0 {
		e, _, _ := pGetErr.Call(h)
		return 0, fmt.Errorf("필터 컴파일 실패: %s", cstr((*byte)(unsafe.Pointer(e))))
	}
	r, _, _ = pSetFilter.Call(h, uintptr(unsafe.Pointer(&prog)))
	pFreeCode.Call(uintptr(unsafe.Pointer(&prog)))
	if int32(r) != 0 {
		e, _, _ := pGetErr.Call(h)
		return 0, fmt.Errorf("필터 적용 실패: %s", cstr((*byte)(unsafe.Pointer(e))))
	}
	return h, nil
}

func loop(h uintptr, link int, sink func(time.Time, []byte, int), logf func(string, ...any), desc string) {
	for {
		var hdr *pcapPkthdr
		var data *byte
		r, _, _ := pNextEx.Call(h, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data)))
		switch int32(r) {
		case 1:
			n := int(hdr.caplen)
			buf := make([]byte, n)
			copy(buf, unsafe.Slice(data, n))
			sink(time.Unix(int64(hdr.sec), int64(hdr.usec)*1000), buf, link)
		case 0:
			continue // timeout
		default:
			e, _, _ := pGetErr.Call(h)
			logf("캡처 중단 %s: %s", desc, cstr((*byte)(unsafe.Pointer(e))))
			return
		}
	}
}

// ---- 연결 소유 프로세스 확인 ----
// 포트 대역만으로는 다른 프로그램 연결이 섞일 수 있어서, 새 연결마다 윈도우 TCP 표에서
// 소유 PID 를 찾고 그 실행 파일 이름이 LaTaleClient 인 연결만 받는다 (이전 수집기와 같은 기준).

var (
	iphlpapi                   = syscall.NewLazyDLL("iphlpapi.dll")
	pGetExtendedTcpTable       = iphlpapi.NewProc("GetExtendedTcpTable")
	pOpenProcess               = kernel32.NewProc("OpenProcess")
	pQueryFullProcessImageName = kernel32.NewProc("QueryFullProcessImageNameW")
	pCloseHandle               = kernel32.NewProc("CloseHandle")
)

func ntohs(v uint32) uint16 { return uint16(v>>8&0xff | v&0xff<<8) }

func processName(pid uint32) string {
	h, _, _ := pOpenProcess.Call(0x1000, 0, uintptr(pid)) // PROCESS_QUERY_LIMITED_INFORMATION
	if h == 0 {
		return ""
	}
	defer pCloseHandle.Call(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := pQueryFullProcessImageName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	return filepath.Base(syscall.UTF16ToString(buf[:size]))
}

// OwnerCheck 는 연결의 소유 프로세스가 라테일인지 본다. TCP 표에 아직 없으면 decided=false.
func OwnerCheck(k FlowKey, s2c bool) (decided, allowed bool) {
	server, sport, client, cport := k.Dst, k.DstPort, k.Src, k.SrcPort
	if s2c {
		server, sport, client, cport = k.Src, k.SrcPort, k.Dst, k.DstPort
	}
	_ = client
	var size uint32
	pGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, 2, 5, 0) // AF_INET, TCP_TABLE_OWNER_PID_ALL
	if size == 0 {
		return false, false
	}
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	r, _, _ := pGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, 2, 5, 0)
	if r != 0 {
		return false, false
	}
	n := *(*uint32)(unsafe.Pointer(&buf[0]))
	for i := uint32(0); i < n; i++ {
		o := 4 + int(i)*24
		if o+24 > len(buf) {
			break
		}
		row := unsafe.Slice((*uint32)(unsafe.Pointer(&buf[o])), 6)
		var remote [4]byte
		copy(remote[:], buf[o+12:o+16])
		if ntohs(row[2]) == cport && remote == server && ntohs(row[4]) == sport {
			name := strings.ToLower(processName(row[5]))
			return true, strings.HasPrefix(name, "lataleclient")
		}
	}
	return false, false
}
