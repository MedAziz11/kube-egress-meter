package main
import (
	"testing"
)

func TestExtractPodUID(t *testing.T) {
	tests := []struct {
		cgroupPath string
		expected   string
	}{
		{"/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod12345678_1234_1234_1234_1234567890ab.slice", "12345678-1234-1234-1234-1234567890ab"},
		{"/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabcdef12_abcd_abcd_abcd_abcdefabcdef.slice", "abcdef12-abcd-abcd-abcd-abcdefabcdef"},
		{"/sys/fs/cgroup/kubepods.slice/kubepods-poddeadbeef_dead_beef_dead_beefdeadbeef.slice", "deadbeef-dead-beef-dead-beefdeadbeef"},
		{"/sys/fs/cgroup/kubepods.slice/kubepods-pod12345678_1234_1234_1234_1234567890ab.slice", "12345678-1234-1234-1234-1234567890ab"},
		{"/sys/fs/cgroup/kubepods.slice/kubepods-podabcdef12_abcd_abcd_abcd_abcdefabcdef.slice", "abcdef12-abcd-abcd-abcd-abcdefabcdef"},
		{"/sys/fs/cgroup/kubepods.slice/kubepods-poddeadbeef_dead_beef_dead_beefdeadbeef.slice", "deadbeef-dead-beef-dead-beefdeadbeef"},
		{"/sys/fs/cgroup/kubepods.slice/kubepods-podinvalid.slice", ""},
	}

	for _, test := range tests {
		result := extractPodUID(test.cgroupPath)
		if result != test.expected {
			t.Errorf("extractPodUID(%q) = %q; expected %q", test.cgroupPath, result, test.expected)
		}
	}
}