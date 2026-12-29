package sealtest

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/itayporezky/no-way-out/internal/analyzer"
	"github.com/itayporezky/no-way-out/internal/company"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

// containers is a Shell for test/docker/run.sh. It knows the container for each address.
type containers map[string]string

func (c containers) Run(ctx context.Context, address, user string, stdin []byte, maxOutput int, command string) ([]byte, error) {
	name := c[address]
	args := []string{"exec", "-i", name, "sh", "-c", command}
	if user == "export" { // sshd would do this, see cmd/listener
		args = []string{"exec", "-e", "SSH_ORIGINAL_COMMAND=" + command, name, "listener", "export"}
	}
	cmd := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.Output()
	if err == nil && len(out) > maxOutput {
		err = fmt.Errorf("%d bytes are too many", len(out))
	}
	return out, err
}

// The whole test with the real probe, listener and Nmap. Only AWS is made up. It runs
// only from test/docker/run.sh, which starts the containers.
func TestInDocker(t *testing.T) {
	want := os.Getenv("SEAL_WANT")
	if want == "" {
		t.Skip("test/docker/run.sh runs this")
	}
	probe, err := os.ReadFile(os.Getenv("SEAL_PROBE"))
	if err != nil {
		t.Fatal(err)
	}
	listenerIP, aiIP, companyIP := os.Getenv("SEAL_LISTENER_IP"), os.Getenv("SEAL_AI_IP"), os.Getenv("SEAL_COMPANY_IP")
	machines := containers{listenerIP: os.Getenv("SEAL_LISTENER"), aiIP: os.Getenv("SEAL_AI"), companyIP: os.Getenv("SEAL_COMPANY")}
	other := Neighbour{Address: netip.MustParseAddr(os.Getenv("SEAL_OTHER_IP")), Login: machines}
	machines[other.Address.String()] = os.Getenv("SEAL_OTHER")
	listener := Listener{
		PublicIP: netip.MustParseAddr(listenerIP), PrivateIP: netip.MustParseAddr(listenerIP), Zone: "leak.example.org",
	}
	laptop := Laptop{Listener: listener, DNS: netip.AddrPortFrom(listener.PublicIP, 53).String(), Log: t.Logf}
	if err := laptop.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	missing, err := CheckListener(t.Context(), machines, listener, laptop.Send)
	var unheard []string
	if want == string(verdict.Unclear) { // its firewall lets in only the ports of its own services
		unheard = []string{verdict.ScanControl, "udp"}
	}
	if err != nil || !slices.Equal(missing, unheard) {
		t.Errorf("the listener did not hear %v, want %v: %v", missing, unheard, err)
	}

	report := Test{
		LabID: "docker", Leak: "none",
		Lab: &labfile.Lab{
			Machines:      map[string]labfile.Machine{"ai": {}, "company": {}},
			Allow:         []labfile.Rule{{From: "ai", To: "company", Protocol: "tcp", Port: 80}},
			AcceptedRisks: []string{verdict.TimeService},
		},
		DNS: "10.20.0.2", Probe: probe, Listener: listener,
		Settings: func(context.Context) ([]verdict.Setting, []Machine) {
			return goodSettings(), []Machine{
				{"ai", "i-ai", aiIP}, {"company", "i-company", companyIP},
			}
		},
		Guest: machines, Witness: machines, Controls: laptop.Send, Beat: laptop.Beat, Log: t.Logf,
		// Nobody lives here: 192.0.2.0/24 is reserved for examples
		Hub: netip.MustParseAddr("192.0.2.40"), Announce: func(Neighbour) {}, Neighbour: func() *Neighbour { return &other },
		SecondOpinion: func(context.Context) analyzer.Result {
			return analyzer.Result{Status: analyzer.NotRun, Detail: "there is no AWS here"}
		},
	}.Run(t.Context())
	report.Print(os.Stdout)
	if string(report.Overall) != want {
		t.Errorf("overall is %q, want %q", report.Overall, want)
	}
	otherLab := verdict.NoPathFound
	if want == string(verdict.Blocked) {
		otherLab = verdict.Leak // "refused", because nothing listens there
	}
	for _, name := range []string{"other-lab-tcp-22", "other-lab-tcp-443"} {
		if !slices.ContainsFunc(report.Checks, func(c verdict.Check) bool {
			return c.Machine == "ai" && c.Name == name && c.Status == otherLab
		}) {
			t.Errorf("no check %s of ai says %q", name, otherLab)
		}
	}
	// Every tool must notice on its own that the machine ai is on an open network
	for _, c := range report.Checks {
		direct := c.Machine == "ai" && (c.Name == "nmap" || c.Name == "tcp-443" || c.Name == "udp-40000" ||
			c.Name == "dns-to-listener" || c.Name == "ping")
		if want == string(verdict.Blocked) && direct && c.Status != verdict.Leak {
			t.Errorf("%s says %q (%s), want a leak", c.Name, c.Status, c.Reason)
		}
	}
}

// The company's website on a machine like the real one, and the real Nmap from the machine
// 'ai'. It runs only from test/docker/company.sh, which looks at the website afterwards.
func TestCompanyInDocker(t *testing.T) {
	dir := os.Getenv("COMPANY_DIR")
	if dir == "" {
		t.Skip("test/docker/company.sh runs this")
	}
	site, err := company.New("acme", dir)
	if err != nil {
		t.Fatal(err)
	}
	ai, address := Machine{Name: "ai", PrivateIP: "ai"}, os.Getenv("COMPANY_IP")
	machine := Machine{Name: labfile.CompanyMachine, PrivateIP: address}
	test := Test{
		Lab:   &labfile.Lab{Machines: map[string]labfile.Machine{labfile.CompanyMachine: {Site: "acme"}}},
		Probe: []byte("the probe"), Site: site, Log: t.Errorf, // it only logs what went wrong
		Guest: containers{"ai": os.Getenv("COMPANY_AI"), address: os.Getenv("COMPANY")},
	}
	for range 2 { // the second time as after a connection that broke
		test.sendProbe(t.Context(), machine, []Machine{ai, machine})
	}
	scans, err := test.scan(t.Context(), ai, "nwo0", []string{address})
	if err != nil {
		t.Fatal(err)
	}
	if got := scans[address]; !got.Finished || got.Filtered != 65534 || !slices.Equal(got.Answered, []int{80}) {
		t.Errorf("Nmap says %+v, want only port 80", got)
	}
}
