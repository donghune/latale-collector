//go:build !windows

package wincapture

import (
	"errors"
	"time"
)

// 리눅스에서는 실시간 캡처 없이 -replay 로만 시험한다.
func StartCapture(string, string, func(time.Time, []byte, int), func(string, ...any)) error {
	return errors.New("실시간 캡처는 윈도우에서만 지원합니다. -replay 를 쓰세요")
}

// OwnerCheck 는 윈도우가 아니면 항상 허용한다 (시험용).
func OwnerCheck(FlowKey, bool) (decided, allowed bool) { return true, true }

// NeedElevation 은 윈도우가 아니면 항상 false.
func NeedElevation(string) bool { return false }

// RelaunchElevated 는 윈도우가 아니면 아무것도 하지 않는다.
func RelaunchElevated() bool { return false }
