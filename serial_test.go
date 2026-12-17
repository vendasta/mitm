package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"testing"
)

func checkSerial(t *testing.T, name string, serial *big.Int) {
	t.Helper()
	if serial.Sign() != 1 {
		t.Errorf("%s serial %v is not positive", name, serial)
	}
	// DER adds a leading zero byte when the top bit is set.
	if n := serial.BitLen()/8 + 1; n > 20 {
		t.Errorf("%s serial is %d octets, want at most 20", name, n)
	}
	// A serial built from an int64, such as a timestamp, never exceeds 63
	// bits. A random 128-bit one practically always does. This catches a
	// return to clock-based serials whatever the date the test runs on.
	if serial.BitLen() <= 63 {
		t.Errorf("%s serial %v fits in an int64, want a random 128-bit value", name, serial)
	}
}

func TestSerialNumbers(t *testing.T) {
	certPEM, keyPEM, err := GenCA("test")
	if err != nil {
		t.Fatal("GenCA:", err)
	}
	ca, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal("X509KeyPair:", err)
	}
	ca.Leaf, err = x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		t.Fatal("ParseCertificate:", err)
	}
	checkSerial(t, "CA", ca.Leaf.SerialNumber)

	leaf, err := GenerateCert(&ca, "example.com")
	if err != nil {
		t.Fatal("GenerateCert:", err)
	}
	checkSerial(t, "leaf", leaf.Leaf.SerialNumber)
}
