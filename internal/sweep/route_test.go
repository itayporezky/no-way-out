package sweep

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
)

var slot1 = netip.MustParsePrefix("10.20.1.0/24")

// A peering that goes before its route would leave the route behind, and nobody could tell
// any more whose it was.
func TestPeeringWaitsForItsRoute(t *testing.T) {
	refused := errors.New("not authorized")
	client := &fakeaws.EC2{Things: append(fakeaws.Lab(1, "lab-a"), fakeaws.Hub()...),
		Fail: map[string]error{"DeleteRoute": refused}}
	var left []Resource
	var err error
	for range 10 {
		left, err = Delete(ctx, client, "lab-a")
	}
	if !errors.Is(err, refused) {
		t.Errorf("got error %v, want the refusal", err)
	}
	// AWS does not delete a network while something in it is left, and the DHCP options go last
	if got := ids(left); !slices.Equal(got, []string{"dopt-lab-a", "pcx-lab-a", "rtb-hub 10.20.1.0/24", "vpc-lab-a"}) {
		t.Errorf("left %v, want the route and what waits for it", got)
	}
}

// While a slow sweep of lab-a works, its slot is freed and lab-b takes it. Then the route to
// the same addresses is lab-b's.
func TestRouteOfTheNextLabStays(t *testing.T) {
	client := &fakeaws.EC2{Things: append(fakeaws.Hub(), fakeaws.Lab(1, "lab-a")...)}
	client.Before = func(call string) {
		if call == "TerminateInstances" { // after the list, and before the routes are deleted
			client.Things = append(slices.DeleteFunc(client.Things, func(t *fakeaws.Thing) bool {
				return t.ID == "rtb-hub 10.20.1.0/24"
			}), fakeaws.Lab(1, "lab-b")...)
		}
	}
	if _, err := Delete(ctx, client, "lab-a"); err != nil {
		t.Fatal(err)
	}
	next, err := List(ctx, client, "lab-b")
	if err != nil || !slices.Contains(ids(next), "rtb-hub 10.20.1.0/24") {
		t.Errorf("lab-b lost its route: %v, %v", next, err)
	}
}

// As after somebody deleted a peering by hand. AWS shows it for some hours more.
func TestRouteThatWasLeftBehind(t *testing.T) {
	setup := func() *fakeaws.EC2 {
		client := &fakeaws.EC2{Things: append(fakeaws.Hub(), fakeaws.HubRoute(1, "lab-a"),
			&fakeaws.Thing{Type: "vpc-peering-connection", ID: "pcx-lab-a", VPC: "vpc-lab-a", Tags: map[string]string{
				"project": "no-way-out", "layer": "lab", "lab_id": "lab-a"}})}
		peering := "pcx-lab-a"
		if _, err := client.DeleteVpcPeeringConnection(ctx, &ec2.DeleteVpcPeeringConnectionInput{VpcPeeringConnectionId: &peering}); err != nil {
			t.Fatal(err)
		}
		return client
	}

	client := setup()
	if left, err := Delete(ctx, client, "lab-a"); len(left) > 0 || err != nil {
		t.Errorf("the sweep of its lab gave %v, %v", left, err)
	}
	if got := client.IDs(); slices.Contains(got, "rtb-hub 10.20.1.0/24") {
		t.Error("the sweep of its lab left the route")
	}

	client = setup()
	client.Past = nil
	ours, err := ListProject(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	var strange []string
	for _, r := range ours {
		if !r.ExpectedHub() {
			strange = append(strange, r.String()+" in layer "+r.Layer)
		}
	}
	if !slices.Equal(strange, []string{"route rtb-hub 10.20.1.0/24 in layer hub"}) {
		t.Errorf("the audit would report %q, want only the route", strange)
	}
}

func TestClearRoute(t *testing.T) {
	dead := fakeaws.HubRoute(1, "lab-gone")
	client := &fakeaws.EC2{Things: append(append(fakeaws.Hub(), dead), fakeaws.Lab(2, "lab-b")...)}
	if err := ClearRoute(ctx, client, slot1); err != nil {
		t.Fatal(err)
	}
	want := (&fakeaws.EC2{Things: append(fakeaws.Hub(), fakeaws.Lab(2, "lab-b")...)}).IDs()
	if got := client.IDs(); !slices.Equal(got, want) {
		t.Errorf("left\n%v\nwant\n%v", got, want)
	}
	if err := ClearRoute(ctx, client, slot1); err != nil {
		t.Errorf("without a route: %v", err)
	}

	client = &fakeaws.EC2{Things: append(fakeaws.Hub(), fakeaws.Lab(1, "lab-a")...)}
	before := client.IDs()
	if err := ClearRoute(ctx, client, slot1); err == nil || !strings.Contains(err.Error(), "pcx-lab-a") {
		t.Errorf("a route that works gave %v, want an error that names its peering", err)
	}
	if !slices.Equal(client.IDs(), before) {
		t.Error("a route that works was deleted")
	}

	client = &fakeaws.EC2{Things: append(fakeaws.Hub(), dead), Fail: map[string]error{"DeleteRoute": errors.New("not authorized")}}
	if err := ClearRoute(ctx, client, slot1); err == nil {
		t.Error("the route could not be deleted, but there was no error")
	}
}

// Everything that somebody adds to the hub is reported, with or without tags.
func TestHubKnowsItsOwnThings(t *testing.T) {
	extra := []*fakeaws.Thing{
		{Type: "route", ID: "rtb-hub 0.0.0.0/0"},
		{Type: "route", ID: "rtb-main-hub 10.0.0.0/8", Peering: "pcx-old"},
		{Type: "internet-gateway", ID: "igw-1", VPC: "vpc-hub"},
		{Type: "instance", ID: "i-1", VPC: "vpc-hub"},
		{Type: "vpc-peering-connection", ID: "pcx-1", VPC: "vpc-hub"},
	}
	client := &fakeaws.EC2{Things: append(fakeaws.Hub(), extra...)}
	ours, err := ListProject(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	var strange []Resource
	for _, r := range ours {
		if !r.ExpectedHub() {
			strange = append(strange, r)
		}
	}
	if got, want := ids(strange), (&fakeaws.EC2{Things: extra}).IDs(); !slices.Equal(got, sorted(want...)) {
		t.Errorf("reports %v, want %v", got, want)
	}
}
