package gospake2

import (
	"testing"
)

// malformedPakeMessages are messages a peer could send in place of its pake
// message. None of them may crash Finish.
var malformedPakeMessages = []struct {
	name string
	msg  []byte
	want string
}{
	{"empty", []byte{}, "pake message is 0 bytes, expected 33"},
	{"side byte only", []byte{0x53}, "pake message is 1 bytes, expected 33"},
	{"17 bytes", append([]byte{0x53}, make([]byte, 16)...), "pake message is 17 bytes, expected 33"},
	// y = 0 decodes to a point of order 4, outside the main subgroup
	{"33 bytes small order point", append([]byte{0x53}, make([]byte, 32)...), "Element is not in right group"},
	// y = 2 has no x on the curve
	{"33 bytes not on curve", append([]byte{0x53, 2}, make([]byte, 31)...), "decoded point is not on curve"},
	{"34 bytes", append([]byte{0x53}, make([]byte, 33)...), "pake message is 34 bytes, expected 33"},
}

func TestFinishRejectsMalformedMessages(t *testing.T) {
	for _, tc := range malformedPakeMessages {
		t.Run(tc.name, func(t *testing.T) {
			s := SPAKE2Symmetric(NewPassword("password"), NewIdentityS("idS"))
			s.Start()
			key, err := s.Finish(tc.msg)
			if err == nil {
				t.Fatalf("Finish(%x) returned key %x and no error", tc.msg, key)
			}
			if err.Error() != tc.want {
				t.Fatalf("Finish(%x) returned %q, want %q", tc.msg, err, tc.want)
			}
		})
	}
}

func TestFinishRejectsWrongSide(t *testing.T) {
	password := NewPassword("password")
	idA := NewIdentityA("idA")
	idB := NewIdentityB("idB")

	a := SPAKE2A(password, idA, idB)
	otherA := SPAKE2A(password, idA, idB)
	msgA := otherA.Start()
	a.Start()
	if _, err := a.Finish(msgA); err == nil {
		t.Errorf("side A accepted a message from side A")
	}

	s := SPAKE2Symmetric(password, NewIdentityS("idS"))
	s.Start()
	if _, err := s.Finish(msgA); err == nil {
		t.Errorf("symmetric side accepted a message from side A")
	}
}

func FuzzFinish(f *testing.F) {
	for _, tc := range malformedPakeMessages {
		f.Add(tc.msg)
	}
	valid := SPAKE2Symmetric(NewPassword("other"), NewIdentityS("idS"))
	f.Add(valid.Start())
	f.Fuzz(func(t *testing.T, msg []byte) {
		s := SPAKE2Symmetric(NewPassword("password"), NewIdentityS("idS"))
		s.Start()
		key, err := s.Finish(msg)
		if err == nil && len(key) == 0 {
			t.Fatalf("Finish(%x) returned neither a key nor an error", msg)
		}
		if err == nil && len(msg) != s.group.ElementSize()+1 {
			t.Fatalf("Finish accepted a %d byte message", len(msg))
		}
	})
}
