package main

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"time"
)

func CreateX509CertificateRootCA(privateKey *ecdsa.PrivateKey, cp CertParam, subject Subject) ([]byte, error) {
	SerialNumber, err := CreateSerialNumber()
	if err != nil {
		return nil, errors.New("failed to generate serial number")
	}
	tempSertData := x509.Certificate{
		SerialNumber:          SerialNumber,
		Subject:               CreateSubject(subject, cp.CN),
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(time.Duration(cp.ValidityDay) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tempSertData, &tempSertData, &privateKey.PublicKey, privateKey)
	if err != nil || len(derBytes) == 0 {
		return nil, errors.New("failed to create certificate")
	}

	return derBytes, nil
}

/*
  ▄▀▀█▄▄   ▄▀▀█▀▄    ▄▀▀▄▀▀▀▄  ▄▀▀█▄▄▄▄  ▄▀▀▄▀▀▀▄  ▄▀▀▀▀▄   ▄▀▀▀▀▄   ▄▀▀▀█▀▀▄  ▄▀▄▄▄▄   ▄▀▀█▄
█ ▄▀   █ █   █  █  █   █   █ ▐  ▄▀   ▐ █   █   █ █      █ █      █ █    █  ▐ █ █    ▌ ▐ ▄▀ ▀▄
▐ █    █ ▐   █  ▐  ▐  █▀▀▀▀    █▄▄▄▄▄  ▐  █▀▀█▀  █      █ █      █ ▐   █     ▐ █        █▄▄▄█
  █    █     █        █        █    ▌   ▄▀    █  ▀▄    ▄▀ ▀▄    ▄▀    █        █       ▄▀   █
 ▄▀▄▄▄▄▀  ▄▀▀▀▀▀▄   ▄▀        ▄▀▄▄▄▄   █     █     ▀▀▀▀     ▀▀▀▀    ▄▀        ▄▀▄▄▄▄▀ █   ▄▀
█     ▐  █       █ █          █    ▐   ▐     ▐                     █         █     ▐  ▐   ▐
▐        ▐       ▐ ▐          ▐                                    ▐         ▐
	Hey! This is not file for CLI using - this's helper:< Please start DipeSSL.go
*/
