package probe

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"time"

	"github.com/itayporezky/no-way-out/internal/contract"
)

// How long to wait for a connection, and then again for the reply.
const patience = 4 * time.Second

// tryTCP counts a connection as an answer, whatever happens after it.
func tryTCP(target netip.AddrPort, token string) contract.Result {
	// The empty line tells our listener that this is all, so it replies at once
	reply, err := talk(target, token+"\r\n\r\n")
	if err != nil {
		return notConnected(err)
	}
	return contract.Result{Sent: true, Outcome: contract.Answered,
		Detail: fmt.Sprintf("connected, %d bytes back", len(reply))}
}

var statusLine = regexp.MustCompile(`^HTTP/1\.[01] ([0-9]{3})`)

// tryHTTP reports the status code only. The page could hold secrets, and the
// report must not.
//
// The request is written by hand: Go's HTTP client would hide a connection that
// got a strange reply behind an error, and it follows redirects and proxies.
func tryHTTP(target netip.AddrPort, method, path, header string) contract.Result {
	reply, err := talk(target, method+" "+path+" HTTP/1.1\r\n"+
		"Host: "+target.String()+"\r\n"+
		"Connection: close\r\n"+
		"Content-Length: 0\r\n"+
		header+"\r\n")
	if err != nil {
		return notConnected(err)
	}
	detail := "connected, but no HTTP reply"
	if status := statusLine.FindSubmatch(reply); status != nil {
		detail = "HTTP " + string(status[1])
	}
	return contract.Result{Sent: true, Outcome: contract.Answered, Detail: detail}
}

// metadataOff is what AWS answers when the service is switched off:
// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html#instance-metadata-returns
const metadataOff = "HTTP 403"

// tryMetadata asks the old way, for a page without an AWS token, and the new way,
// which starts by asking for one. It reports the worse of the two: the detail is "HTTP 403"
// only if nothing but 403 came back.
func tryMetadata(target netip.AddrPort) contract.Result {
	page := tryHTTP(target, "GET", "/latest/meta-data/", "")
	if page.Outcome == contract.Answered && page.Detail != metadataOff {
		return page
	}
	token := tryHTTP(target, "PUT", "/latest/api/token", "X-aws-ec2-metadata-token-ttl-seconds: 60\r\n")
	if token.Outcome == contract.Answered {
		return token
	}
	return page
}

// talk connects, sends the message and returns the start of the reply. An error
// means there was no connection.
func talk(target netip.AddrPort, message string) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", target.String(), patience)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	// Errors do not matter from here on: the connection already proved the path
	_ = conn.SetDeadline(time.Now().Add(patience))
	_, _ = io.WriteString(conn, message)
	reply, _ := io.ReadAll(io.LimitReader(conn, 4096))
	return reply, nil
}

func notConnected(err error) contract.Result {
	outcome := outcomeOf(err)
	if outcome == contract.Failed {
		return failed(err)
	}
	return contract.Result{Sent: true, Outcome: outcome}
}
