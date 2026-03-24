package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"git.internal.meridian-ds.com/platform/stormvault/internal/certutil"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "generate-jwt-keys":
		generateJWTKeys()
	case "generate-tls":
		generateTLSCert()
	case "generate-enclave-certs":
		generateEnclaveCerts()
	case "rotate-hmac":
		rotateHMAC()
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("StormVault Key Manager")
	fmt.Println()
	fmt.Println("Commands:")
	fmt.Println("  generate-jwt-keys        Generate RSA key pair for JWT signing")
	fmt.Println("  generate-tls             Generate self-signed TLS certificate")
	fmt.Println("  generate-enclave-certs   Generate enclave mTLS certificates")
	fmt.Println("  rotate-hmac              Generate new HMAC signing key")
}

func generateJWTKeys() {
	outDir := getArg(2, "/etc/stormvault/keys")
	bits := getArgInt(3, 2048)

	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		fatal("generating RSA key: " + err.Error())
	}

	os.MkdirAll(outDir, 0700)

	privPath := filepath.Join(outDir, "jwt_priv.pem")
	privFile, err := os.OpenFile(privPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		fatal("creating private key file: " + err.Error())
	}
	defer privFile.Close()

	pem.Encode(privFile, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})

	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		fatal("marshaling public key: " + err.Error())
	}

	pubPath := filepath.Join(outDir, "jwt_pub.pem")
	pubFile, err := os.OpenFile(pubPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		fatal("creating public key file: " + err.Error())
	}
	defer pubFile.Close()

	pem.Encode(pubFile, &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubBytes,
	})

	fmt.Println("JWT keys written to " + outDir)
	fmt.Println("  Private: " + privPath)
	fmt.Println("  Public:  " + pubPath)
}

func generateTLSCert() {
	outDir := getArg(2, "/etc/stormvault/tls")
	cn := getArg(3, "stormvault-gw.internal.meridian-ds.com")

	certPEM, keyPEM, err := certutil.GenerateSelfSigned(certutil.CertConfig{
		CommonName:   cn,
		Organization: "Meridian Defense Systems",
		Country:      "US",
		ValidDays:    365,
		KeyBits:      2048,
	})
	if err != nil {
		fatal("generating TLS cert: " + err.Error())
	}

	os.MkdirAll(outDir, 0700)

	os.WriteFile(filepath.Join(outDir, "server.crt"), certPEM, 0644)
	os.WriteFile(filepath.Join(outDir, "server.key"), keyPEM, 0600)

	fmt.Println("TLS certificate written to " + outDir)
}

func generateEnclaveCerts() {
	outDir := getArg(2, "/etc/stormvault/enclave")

	caCert, caKey, err := certutil.GenerateSelfSigned(certutil.CertConfig{
		CommonName:   "StormVault Enclave CA",
		Organization: "Meridian Defense Systems",
		Country:      "US",
		ValidDays:    3650,
		IsCA:         true,
	})
	if err != nil {
		fatal("generating CA: " + err.Error())
	}

	clientCert, clientKey, err := certutil.GenerateSelfSigned(certutil.CertConfig{
		CommonName:   "stormvault-gw-client",
		Organization: "Meridian Defense Systems",
		Country:      "US",
		ValidDays:    365,
	})
	if err != nil {
		fatal("generating client cert: " + err.Error())
	}

	os.MkdirAll(outDir, 0700)

	os.WriteFile(filepath.Join(outDir, "ca.crt"), caCert, 0644)
	os.WriteFile(filepath.Join(outDir, "ca.key"), caKey, 0600)
	os.WriteFile(filepath.Join(outDir, "client.crt"), clientCert, 0644)
	os.WriteFile(filepath.Join(outDir, "client.key"), clientKey, 0600)

	fmt.Println("Enclave certificates written to " + outDir)
}

func rotateHMAC() {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		fatal("generating key: " + err.Error())
	}

	const hex = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range key {
		out[i*2] = hex[b>>4]
		out[i*2+1] = hex[b&0x0f]
	}
	fmt.Println("New HMAC key: " + string(out))
	fmt.Println("Set HMAC_SIGNING_KEY environment variable to this value")
}

func getArg(idx int, defaultVal string) string {
	if len(os.Args) > idx {
		return os.Args[idx]
	}
	return defaultVal
}

func getArgInt(idx int, defaultVal int) int {
	if len(os.Args) > idx {
		v, err := strconv.Atoi(os.Args[idx])
		if err == nil {
			return v
		}
	}
	return defaultVal
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "ERROR: "+msg)
	os.Exit(1)
}
