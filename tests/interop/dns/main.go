// Serve only the disposable gate's zone on the container's loopback.
package main

import (
	"log"
	"net"
	"os"
	"strings"

	"github.com/miekg/dns"
)

func main() {
	data, err := os.ReadFile("/tmp/gate.zone")
	if err != nil {
		log.Fatal(err)
	}
	txt, err := dns.NewRR(strings.TrimSpace(string(data)))
	if err != nil {
		log.Fatal(err)
	}
	dns.HandleFunc(".", func(w dns.ResponseWriter, q *dns.Msg) {
		answer := new(dns.Msg)
		answer.SetReply(q)
		answer.Authoritative = true
		answer.RecursionAvailable = true
		for _, question := range q.Question {
			switch strings.ToLower(question.Name) {
			case "_fabric.gate.test.":
				if question.Qtype == dns.TypeTXT {
					answer.Answer = append(answer.Answer, txt)
				}
			case "gate.test.":
				if question.Qtype == dns.TypeA {
					last := byte(1)
					if _, err := os.Stat("/tmp/rotate"); err == nil {
						last = 2
					}
					answer.Answer = append(answer.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
						A:   net.IPv4(127, 0, 0, last),
					})
				}
			default:
				answer.Rcode = dns.RcodeNameError
			}
		}
		if err := w.WriteMsg(answer); err != nil {
			log.Print(err)
		}
	})
	log.Fatal(dns.ListenAndServe("127.0.0.1:53", "udp", nil))
}
