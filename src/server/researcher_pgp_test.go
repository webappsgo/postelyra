package server

import (
	"bytes"
	"context"
	"crypto"
	"net"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestLoadResearcherPublicKeyAndArmoredAcknowledgment(t *testing.T) {
	entity, err := openpgp.NewEntity("Researcher", "", "researcher@example.test", &packet.Config{DefaultHash: crypto.SHA256, DefaultCipher: packet.CipherAES256, Time: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	var public bytes.Buffer
	writer, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(writer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadResearcherPublicKey(context.Background(), public.String())
	if err != nil {
		t.Fatalf("load researcher key: %v", err)
	}
	ciphertext, err := encryptSecurityPGP(loaded, []byte("tracking only"))
	if err != nil {
		t.Fatal(err)
	}
	armored, err := armorSecurityMessage(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	block, err := armor.Decode(bytes.NewReader(armored))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := openpgp.ReadMessage(block.Body, openpgp.EntityList{entity}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var plain bytes.Buffer
	if _, err := plain.ReadFrom(decoded.UnverifiedBody); err != nil {
		t.Fatal(err)
	}
	if plain.String() != "tracking only" {
		t.Fatalf("decrypted acknowledgment = %q", plain.String())
	}
}

func TestResearcherPublicKeyValidationAndSSRFAddressFiltering(t *testing.T) {
	if _, err := loadResearcherPublicKey(context.Background(), "not an armored key"); err == nil {
		t.Fatal("invalid pasted key was accepted")
	}
	for _, test := range []struct {
		ip   string
		want bool
	}{{"1.1.1.1", true}, {"10.1.2.3", false}, {"127.0.0.1", false}, {"192.0.2.4", false}, {"100.64.1.1", false}, {"2001:db8::1", false}, {"fd00::1", false}} {
		if got := safePublicAddress(net.ParseIP(test.ip)); got != test.want {
			t.Errorf("safePublicAddress(%s) = %t, want %t", test.ip, got, test.want)
		}
	}
	if _, err := fetchResearcherPublicKey(context.Background(), "http://keys.example/key.asc"); err == nil {
		t.Fatal("non-HTTPS key URL was accepted")
	}
}
