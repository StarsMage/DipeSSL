// SSL it's me^-^

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

var asciiArt = `` +
	"▄▀▀█▄▄   ▄▀▀█▀▄    ▄▀▀▄▀▀▀▄  ▄▀▀█▄▄▄▄" + "\x1b[95m" + "  ▄▀▀▀▀▄  ▄▀▀▀▀▄  ▄▀▀▀▀▄" + "\x1b[0m" + "\n" +
	"█ ▄▀   █ █   █  █  █   █   █ ▐  ▄▀   ▐" + "\x1b[95m" + " █ █   ▐ █ █   ▐ █    █" + "\x1b[0m" + "\n" +
	"▐ █    █ ▐   █  ▐  ▐  █▀▀▀▀    █▄▄▄▄▄" + "\x1b[95m" + "     ▀▄      ▀▄   ▐    █" + "\x1b[0m" + "\n" +
	"  █    █     █        █        █    ▌" + "\x1b[95m" + "  ▀▄   █  ▀▄   █      █" + "\x1b[0m" + "\n" +
	" ▄▀▄▄▄▄▀  ▄▀▀▀▀▀▄   ▄▀        ▄▀▄▄▄▄" + "\x1b[95m" + "    █▀▀▀    █▀▀▀     ▄▀▄▄▄▄▄▄▀" + "\x1b[0m" + "\n" +
	"█     ▐  █       █ █          █    ▐" + "\x1b[95m" + "    ▐       ▐        █" + "\x1b[0m" + "\n" +
	"▐        ▐       ▐ ▐          ▐" + "\x1b[95m" + "                          ▐" + "\x1b[0m" + "\n"

var name = "01100100 01101001 01110000 01100101 01010011 01010011 01001100 \n"

type CertParam struct {
	CN          string   // Common name
	SANs        []string // subject alternativite names
	ValidityDay int      // validity
	ECDSAType   string   // type ECDSA encode
}

type Subject struct {
	C  string // country
	O  string // organization
	OU string // organization unit
	L  string // locality
	ST string // province/state
}

type Path struct {
	CertPath string // path certificate
	KeyPath  string // path key
}

func CreateSerialNumber() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func CreateSubject(subject Subject, cn string) pkix.Name {
	name := pkix.Name{
		CommonName: cn,
	}
	if subject.C != "" {
		name.Country = []string{subject.C}
	}
	if subject.O != "" {
		name.Organization = []string{subject.O}
	}
	if subject.OU != "" {
		name.OrganizationalUnit = []string{subject.OU}
	}
	if subject.L != "" {
		name.Locality = []string{subject.L}
	}
	if subject.ST != "" {
		name.Province = []string{subject.ST}
	}
	return name
}

func createKey(ECDSA string) (*ecdsa.PrivateKey, error) {
	curve := elliptic.P256()
	switch strings.TrimSpace(strings.ToLower(ECDSA)) {
	case "p-256":
		curve = elliptic.P256()
	case "p-384":
		curve = elliptic.P384()
	case "p-521":
		curve = elliptic.P521()
	default:
		fmt.Println("undefiend ECDSA type")
	}
	fmt.Printf("USING %s\n", strings.TrimSpace(ECDSA))

	privateKey, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, errors.New("failed generate private key")
	}

	return privateKey, nil
}

func createX509Certificate(privateKey *ecdsa.PrivateKey, cp CertParam, subject Subject) ([]byte, error) {
	SerialNumber, err := CreateSerialNumber()
	if err != nil {
		return nil, errors.New("failed to generate serial number")
	}
	tempSertData := x509.Certificate{
		SerialNumber:          SerialNumber,
		Subject:               CreateSubject(subject, cp.CN),
		DNSNames:              cp.SANs,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Duration(cp.ValidityDay) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tempSertData, &tempSertData, &privateKey.PublicKey, privateKey)
	if err != nil || len(derBytes) == 0 {
		return nil, errors.New("failed to create certificate")
	}

	return derBytes, nil
}

func saveAndKeyToPEM(certificate []byte, privKey *ecdsa.PrivateKey, certPath, keyPath string, sha256File bool) error {
	// certificate
	certFile, err := os.Create(certPath)
	if err != nil {
		return fmt.Errorf("failed to create cert file: %w", err)
	}

	defer certFile.Close()

	hasher := sha256.New()
	var writer io.Writer = certFile

	if sha256File {
		writer = io.MultiWriter(certFile, hasher)
	}

	certPemBlock := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certificate,
	}

	if err := pem.Encode(writer, certPemBlock); err != nil {
		return fmt.Errorf("failed to write cert to pem: %w", err)
	}

	if sha256File {
		certFileSha256, err := os.Create(certPath + ".sha256")
		if err != nil {
			return fmt.Errorf("failed to create cert sha256 file: %w", err)
		}
		defer certFileSha256.Close()

		hexHash := fmt.Sprintf("%x", hasher.Sum(nil))

		line := fmt.Sprintf("%s %s\n", hexHash, filepath.Base(certPath))

		if _, err := certFileSha256.WriteString(line); err != nil {
			return fmt.Errorf("failed to write cert sha256: %w", err)
		}

		io.WriteString(os.Stdout, line)
	}

	//

	// key
	hasher.Reset()
	keyFile, err := os.Create(keyPath)
	if err != nil {
		return fmt.Errorf("failed to create key file: %w", err)
	}

	defer keyFile.Close()

	if !sha256File {
		writer = io.MultiWriter(keyFile, hasher)
	}

	keyDerBytes, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("failed to marshal ecdsa private key: %w", err)
	}

	writer = keyFile
	if sha256File {
		writer = io.MultiWriter(keyFile, hasher)
	}

	keyPemBlock := &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyDerBytes,
	}

	if err := pem.Encode(writer, keyPemBlock); err != nil {
		return fmt.Errorf("failed to write key to pem: %w", err)
	}

	if sha256File {
		keyFileSha256, err := os.Create(keyPath + ".sha256")
		if err != nil {
			return fmt.Errorf("failed to create key sha256 file: %w", err)
		}
		defer keyFileSha256.Close()

		hexHash := fmt.Sprintf("%x", hasher.Sum(nil))

		line := fmt.Sprintf("%s %s\n", hexHash, filepath.Base(keyPath))

		if _, err := keyFileSha256.WriteString(line); err != nil {
			return fmt.Errorf("failed to write key sha256: %w", err)
		}

		io.WriteString(os.Stdout, line)
	}
	//

	return nil

}

func main() {

	// banner
	fmt.Println(asciiArt)
	for i := 0; i < len(name); i++ {
		fmt.Print("-")
	}
	fmt.Println()
	fmt.Printf("Time Start: %s\n", time.Now().Format(time.DateTime))
	//

	//------- CertParam ----
	commonName := flag.String("cn", "", "common name SSL certificate.Required field.")                                                                  // CN
	subjAltName := flag.String("san", "", "SAN(subject alternativite name) SSL certificate.EXAMPLE - hoster.com,hostok.com,hostomer.com,hostitron.com") // SAN
	validityDay := flag.Int("day", 90, "Validity(Days). Standart - 90 days.")
	typeECDSA := flag.String("ecdsa", "P-256", "Type ECDSA encode. Standart - P-256.")

	//----------------------

	//------ Subject -------
	country := flag.String("c", "", "Country.Format - RU,US,EN.")
	organization := flag.String("o", "", "Organization. Format = My compane LLC.")
	organizationUint := flag.String("ou", "", "Organization Uint. Format = IT Department.")
	locality := flag.String("l", "", "Locality. Format = Berlin.")
	stateProvince := flag.String("s", "", "State/Province. Format = State Washington.")

	//---------------------

	//------- Path ---------
	certPath := flag.String("pc", "", "Path certificate. C:\\ilovedipessl\\crt.crt or home/ilovedipessl/crt.crt. Standart dir use + crt.crt")
	keyPath := flag.String("pk", "", "Path key. C:\\ilovedipessl\\key.key or home/ilovedipessl/key.key.Standart dir use + key.key ")

	//----------------------

	// -------Sha256--------
	CreateSha256 := flag.Bool("sha256", false, "Create *.crt.sha256 and *.key.sha256.")
	// ---------------------

	//-------RootCa--------
	RootCaFlag := flag.Bool("RootCA", false, "Create cert with privelegie RootCa.")
	//---------------------

	// parse
	flag.Parse()
	//

	if *commonName == "" {
		flag.PrintDefaults()
		log.Fatal("required field not using!")
	}

	// Struct create
	// Certificate parametr
	trimCN := strings.TrimSpace(*commonName)
	UserCertParam := CertParam{
		CN:          trimCN,
		SANs:        strings.Split(*subjAltName, ","),
		ValidityDay: *validityDay,
		ECDSAType:   strings.TrimSpace(*typeECDSA),
	}
	if !slices.Contains(UserCertParam.SANs, trimCN) {
		UserCertParam.SANs = append(UserCertParam.SANs, trimCN)
	}

	// Subject
	UserSubject := Subject{
		C:  strings.TrimSpace(*country),
		O:  strings.TrimSpace(*organization),
		OU: strings.TrimSpace(*organizationUint),
		L:  strings.TrimSpace(*locality),
		ST: strings.TrimSpace(*stateProvince),
	}

	// Path
	// Parsing path
	trimPath := strings.TrimSpace(*certPath)
	trimKey := strings.TrimSpace(*keyPath)
	if trimPath == "" && *RootCaFlag {
		trimPath = filepath.Join(".", "RootCA_crt.crt")
	} else if trimPath == "" {
		trimPath = filepath.Join(".", "crt.crt")
	}

	if trimKey == "" && *RootCaFlag {
		trimKey = filepath.Join(".", "RootCA_key.key")
	} else if trimKey == "" {
		trimKey = filepath.Join(".", "key.key")
	}
	//
	UserPath := Path{
		CertPath: trimPath,
		KeyPath:  trimKey,
	}
	//

	// create keys
	privateKey, err := createKey(UserCertParam.ECDSAType)
	if err != nil {
		panic(err)
	}
	// check len
	bytePrivKey, err := privateKey.PublicKey.ECDH()
	if err != nil {
		panic(err)
	}
	pub := bytePrivKey.Bytes()
	fmt.Printf("len hex key : %v\n", len(hex.EncodeToString(pub)))
	//
	//

	// create x509 certificate
	var certificateX509 []byte
	if *RootCaFlag {
		fmt.Println("One minute,please! For create RootCA flag will use DipeRootCA.go")
		certificateX509, err = CreateX509CertificateRootCA(privateKey, UserCertParam, UserSubject)
	} else {
		certificateX509, err = createX509Certificate(privateKey, UserCertParam, UserSubject)
	}
	// check len
	fmt.Printf("length binary certificate : %d\n", len(certificateX509))
	//

	//

	// save certificat
	if err := saveAndKeyToPEM(certificateX509, privateKey, UserPath.CertPath, UserPath.KeyPath, *CreateSha256); err != nil {
		panic(err)
	}
	//
	//
	io.WriteString(os.Stdout, "EXECUTE\n!")
	io.WriteString(os.Stdout, name)
}

/*
 * 1.update for RootCA self-signeg - execute
 * 2.hex key -> lenght hex key - execute
 * 3.sha256 .crt and .key ( DONT execute but we need create .sha256 file and flag -sha256) - execute
 * 4.-pc and -p╨╗ not required field use GETDIR and standart name certificate.crt and key.key - execute
 * 5.time write - execute
 * 6. fix CH appened in SANs - execute
 * 7. swap KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment on KeyUsage: x509.KeyUsageDigitalSignature - execute
 * 8.create server.go for test sert - execute
 * 9.tests file for linux and windows - execute
 * 10. C,L,OU,ST using in generate server - execute
 * 11. C,ST,L,OU,O - not required flag - execute
 */

/* test
 *go run DipeSSL.go -cn domain.net -san domains.net,api.domain.net,goto.net -c US -day 180 -ecdsa P-256 -l California -o DomikaNet -ou "DomikaNet LLC."  -s california
 */

/*test for windwos
 *powershell -ExecutionPolicy Bypass -File .\test.ps1
 */
