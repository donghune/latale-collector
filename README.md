# 라테일 캐릭터 정보 수집기

[라테일 캐릭터 정보](https://character.latale.wiki) 사이트에 내 캐릭터를 등록하는 윈도우용 프로그램입니다.
게임을 하는 동안 라테일 게임 서버와 주고받는 통신을 모아 사이트 서버로 보냅니다.
장비·가방·창고·펫·성물·업적 같은 정보는 서버가 이 통신을 해석해서 만듭니다.

- 다운로드: [Releases](https://github.com/donghune/latale-collector/releases/latest) 의 `LaTaleCollector.exe`
- 등록 방법: https://character.latale.wiki/#/join

## 하는 일

```
 내 PC                                                     사이트 서버
┌──────────────────────────────────────────────┐         ┌──────────────────────────┐
│ LaTaleClient.exe ⇄ 라테일 게임 서버           │         │                          │
│        │ (같은 통신을 옆에서 받아 봄)          │  HTTPS  │ 토큰 확인                 │
│        ▼                                      │ ──────▶ │ 복호화·해석               │
│ LaTaleCollector.exe                           │         │ 캐릭터별 최신 상태 저장    │
│  1. 받기: 게임 서버 포트(10000~19999) TCP      │         │        │                 │
│  2. 거르기: LaTaleClient 가 연 연결만          │         │        ▼                 │
│  3. 자르기: TCP 를 이어 붙여 게임 통신 단위로   │         │ character.latale.wiki    │
│  4. 보내기: 해석 없이 원본 그대로 묶어서 전송   │         │                          │
│  상태 화면: http://127.0.0.1:3077 (내 PC 전용) │         │                          │
└──────────────────────────────────────────────┘         └──────────────────────────┘
```

1. **받기** — 게임 통신을 가로채거나 바꾸지 않고, 오가는 사본만 받아 봅니다.
   [Npcap](https://npcap.com) 이 깔려 있으면 Npcap 을, 없으면 윈도우 기본 기능(raw socket, `SIO_RCVALL`)을 씁니다.
   기본 기능은 관리자 권한이 필요해서 실행할 때 권한 확인 창이 뜨고,
   받는 패킷이 막히지 않게 윈도우 방화벽에 이 exe 의 받기 허용 규칙(`LaTale Collector (raw capture)`)을 한 번 만듭니다.
2. **거르기** — 새 연결마다 윈도우 TCP 표에서 그 연결을 연 프로그램을 찾아, `LaTaleClient` 가 연 연결만 남깁니다.
   브라우저·메신저 같은 다른 프로그램의 통신은 보내지 않습니다.
3. **자르기** — 라테일 통신은 `길이(2바이트) + 암호화 여부(2바이트) + 본문` 단위로 오갑니다.
   TCP 조각을 순서대로 이어 붙인 뒤 이 머리를 따라 단위별로 자릅니다.
   캡처가 잠깐 끊기면 머리 4개 이상이 빈틈없이 이어지는 자리를 찾아 다시 맞춥니다.
   **수집기는 게임 통신을 복호화하지 않고, 복호화 키도 들어 있지 않습니다.** 해석은 서버가 합니다.
4. **보내기** — 32개씩(또는 0.25초마다) 묶어 설정 파일의 `ingestUrl` 로 HTTPS 전송합니다.
   실패하면 대기열(최대 4096개)에 두었다가 간격을 늘려 가며 다시 보냅니다.

## 보내는 것과 보내지 않는 것

통신 단위마다 다음을 보냅니다.

| 항목 | 내용 |
|---|---|
| `rawBase64` | 게임 통신 단위 원본 (암호화된 그대로) |
| `direction` | 서버→PC / PC→서버 |
| `sourceAddress`, `destinationAddress` | 내 PC 주소와 게임 서버 주소 (IP:포트) |
| `capturedAt`, `connectionId`, `sequence` | 받은 시각, 연결 구분, 순서 |
| `clientId`, `clientLabel` | 설정 파일의 장치 이름. 비어 있으면 PC 이름 |

- 보내지 않음: 키보드 입력, 화면, 파일, 브라우저·다른 프로그램 통신, 마이크·카메라. 계정 비밀번호는 브라우저 로그인에서 입력하므로 수집 대상이 아닙니다.
- 게임 통신 안에는 캐릭터 이름, 주변 캐릭터, 채팅 같은 게임 속 정보가 들어 있을 수 있습니다.
- 게임 클라이언트 메모리를 읽거나 바꾸지 않고, 게임에 아무것도 보내지 않습니다.

## 쓰는 법

1. [Releases](https://github.com/donghune/latale-collector/releases/latest) 에서 `LaTaleCollector.exe` 를 받습니다.
2. 이 PC 전용 설정 파일 `collector-config.json` 을 받아 exe 와 같은 폴더에 둡니다.
   받는 방법은 [등록 방법](https://character.latale.wiki/#/join) 페이지에 있습니다.
   ([예시](collector-config.example.json). 토큰은 PC 마다 따로 받고 다른 사람과 나눠 쓰지 않습니다.)
3. exe 를 실행합니다. 서명 없는 프로그램이라 SmartScreen 경고가 뜨면 **추가 정보 → 실행**,
   관리자 권한 확인 창에서 **예**를 누릅니다. 상태 화면이 열리면 준비된 것입니다.
4. 게임을 껐다 켜서 캐릭터로 들어갑니다. 장비·가방·창고 정보는 접속할 때 한꺼번에 옵니다.

옵션: `-capture npcap|raw|auto`, `-port 3077`, `-no-browser`, `-config 경로`,
`-dump 파일`(보내지 않고 파일에만 기록 — 무엇이 나가는지 직접 확인할 때).

지우기: exe·설정 파일을 지우고, 방화벽 규칙은
`netsh advfirewall firewall delete rule name="LaTale Collector (raw capture)"` 로 지웁니다.
설치·자동 실행·서비스 등록은 하지 않습니다.

## 직접 빌드해서 확인하기

```sh
./scripts/build.sh      # Go 1.22, dist/LaTaleCollector.exe + SHA256SUMS
```

릴리스의 `SHA256SUMS` 와 비교하면 올려 둔 exe 가 이 소스로 만든 것인지 확인할 수 있습니다.

## 구조

| 파일 | 역할 |
|---|---|
| `cmd/collector/main.go` | 설정 읽기, 캡처 시작, 상태 화면(127.0.0.1 전용) |
| `cmd/collector/web/index.html` | 상태 화면 |
| `internal/wincapture/capture_windows.go` | Npcap(wpcap.dll) 수신, 연결 소유 프로그램 확인 |
| `internal/wincapture/raw_windows.go` | Npcap 없을 때 윈도우 기본 수신, 관리자 권한·방화벽 규칙 |
| `internal/wincapture/tcp.go` | TCP 재조립, 게임 통신 단위 자르기 |
| `internal/wincapture/remote.go` | 묶음 전송·재시도 |

라테일은 ACTOZ SOFT 의 게임이며, 이 프로젝트는 게임사와 관계없는 개인 팬 프로젝트입니다.
