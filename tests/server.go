package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

const (
	red    = "\033[31m"
	reset  = "\033[0m"
	purple = "\x1b[95m"
)

type PortHTTPs struct {
	port int
}

type Respone struct {
	OK        bool   `json:"ok"`
	TimeTest  string `json:"time"`
	MagicByte string `json:"MagicByte"`
	Host      string `json:"Host"`
	TLS       TLS    `json:"TLS"`
}

type TLS struct {
	TLSVersion         uint16 `json:"TLS_Version"`
	TLSName            string `json:"TLS_Name"`
	TLSCipher          uint16 `json:"TLS_Cipher"`
	TLSCipherName      string `json:"TLS_CipherName"`
	TLSNegotiatedProto string `json:"TLS_NegotiatedProto"`
}

var asciiArtServer = purple + `
######     ######     #       #   ######                                #
#######                        #  #     #             ########## ######### #       #
#     ########## ##########  #      #   ##########         #  #       #  #     #
#          #          #           ##         #            #   #       #       #
#          #          #         ##           #         # #    #       #     ##
#         #          #        ##            #           #     #########   ##
##########   ##         ##       ##            ##             #              ##

` + reset

func PageStart(w http.ResponseWriter, r *http.Request) {
	//w.Header().Set("Content-Type", "text/plain; charset=utf8")
	//io.WriteString(w, "Hello, This is SSL Test Page")
	w.Header().Set("Content-Type", "application/json")
	data, err := json.Marshal(Respone{OK: true, TimeTest: time.Now().Format("2006-01-02 15:04:05"), MagicByte: "0xD5", Host: r.Host,
		TLS: TLS{TLSVersion: r.TLS.Version, TLSName: r.TLS.ServerName, TLSCipher: r.TLS.CipherSuite, TLSCipherName: tls.CipherSuiteName(r.TLS.CipherSuite), TLSNegotiatedProto: r.TLS.NegotiatedProtocol}})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(data)
}

func (p PortHTTPs) Redir(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, fmt.Sprintf("https://localhost:%d%s", p.port, r.URL.RequestURI()), http.StatusMovedPermanently)
}

func main() {
	portRedir := flag.Int64("pr", 8080, "port to server redirect . 8080 standart")
	portRaw := flag.Int64("p", 8443, "port to server. 8443 standart")
	certPath := flag.String("pc", "", "Path certificate. C:\\ilovedipessl\\crt.crt or home/ilovedipessl/crt.crt. Standart dir use + crt.crt")
	keyPath := flag.String("pk", "", "Path key. C:\\ilovedipessl\\key.key or home/ilovedipessl/key.key.Standart dir use + key.key ")
	flag.Parse()
	// Path
	// Parsing path
	trimPath := strings.TrimSpace(*certPath)
	trimKey := strings.TrimSpace(*keyPath)
	if trimPath == "" || trimKey == "" {
		fmt.Println("undefined path cert/key")
		return
	}
	//
	//
	fmt.Println(asciiArtServer)
	fmt.Println("———————————————————————————————————")
	fmt.Printf("Listening: https://localhost:%d\nListening Redir: http://localhost:%d\nPort: %d\nPort Redirect: %d\ncertificate: %s\nkey: %s\nversion server: v1.0\n",
		*portRaw, *portRedir,
		*portRaw, *portRedir,
		*certPath, *keyPath,
	)
	fmt.Println("———————————————————————————————————")
	go func() {
		ports := PortHTTPs{port: int(*portRaw)}
		muxRedir := http.NewServeMux()
		muxRedir.HandleFunc("GET /", ports.Redir)
		if err := http.ListenAndServe(fmt.Sprintf(":%d", *portRedir), muxRedir); err != nil {
			log.Printf("%s%v%s", red, err, reset)
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("/", PageStart)
	if err := http.ListenAndServeTLS(fmt.Sprintf(":%d", *portRaw),
		trimPath, trimKey, mux); err != nil {
		log.Fatalf("%s%v%s", red, err, reset)
	}
}
