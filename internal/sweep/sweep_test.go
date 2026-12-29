package sweep

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/itayporezky/no-way-out/internal/fakeaws"
)

var ctx = context.Background()

// others is what must survive: the hub, the image layer, another lab, and older things that
// belong to somebody else, one of them with tags that look a little like ours.
func others() []*fakeaws.Thing {
	image := map[string]string{"project": "no-way-out", "layer": "image"}
	lookalike := map[string]string{"project": "shop", "layer": "lab", "lab_id": "lab-a"}
	return append(append(fakeaws.Lab(2, "lab-b"), fakeaws.Hub()...),
		&fakeaws.Thing{Type: "image", ID: "ami-base", Tags: image},
		&fakeaws.Thing{Type: "snapshot", ID: "snap-base", Tags: image},
		&fakeaws.Thing{Type: "vpc", ID: "vpc-builder", Tags: image},
		&fakeaws.Thing{Type: "instance", ID: "i-builder", VPC: "vpc-builder", Tags: image},
		&fakeaws.Thing{Type: "network-interface", ID: "eni-builder", VPC: "vpc-builder", GoesWith: "i-builder"},
		&fakeaws.Thing{Type: "volume", ID: "vol-image", Tags: map[string]string{
			"project": "no-way-out", "layer": "image", "lab_id": "lab-a"}},
		&fakeaws.Thing{Type: "volume", ID: "vol-no-layer", Tags: map[string]string{"project": "no-way-out"}},

		&fakeaws.Thing{Type: "vpc", ID: "vpc-old"},
		&fakeaws.Thing{Type: "subnet", ID: "subnet-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "security-group", ID: "sg-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "security-group", ID: "sg-old-default", VPC: "vpc-old", Default: true},
		&fakeaws.Thing{Type: "route-table", ID: "rtb-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "route", ID: "rtb-old 0.0.0.0/0"}, // goes with its table, so it is not in TestLists
		&fakeaws.Thing{Type: "vpc-peering-connection", ID: "pcx-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "internet-gateway", ID: "igw-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "network-interface", ID: "eni-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "network-interface", ID: "eni-old-lambda", VPC: "vpc-old", MadeByAWS: true},
		&fakeaws.Thing{Type: "natgateway", ID: "nat-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "vpc-endpoint", ID: "vpce-old", VPC: "vpc-old"},
		&fakeaws.Thing{Type: "elastic-ip", ID: "eipalloc-old"},
		&fakeaws.Thing{Type: "volume", ID: "vol-old"},
		&fakeaws.Thing{Type: "dhcp-options", ID: "dopt-old"},
		&fakeaws.Thing{Type: "snapshot", ID: "snap-old"},
		// Must stay, but nobody has to hear of it, so it is not in TestLists
		&fakeaws.Thing{Type: "network-insights-access-scope", ID: "nis-old"},
		&fakeaws.Thing{Type: "volume", ID: "vol-shop", Tags: lookalike},
		&fakeaws.Thing{Type: "vpc", ID: "vpc-shop", Tags: lookalike},
		&fakeaws.Thing{Type: "subnet", ID: "subnet-shop", VPC: "vpc-shop"},
		// Somebody else's, although it is inside the lab's network
		&fakeaws.Thing{Type: "network-interface", ID: "eni-shop", VPC: "vpc-lab-a", Tags: lookalike},
	)
}

func ids(list []Resource) []string {
	var found []string
	for _, r := range list {
		found = append(found, r.ID)
	}
	slices.Sort(found)
	return found
}

func sorted(list ...string) []string {
	slices.Sort(list)
	return list
}

// One lab with one of everything goes away, over several passes. Nothing else does.
func TestDeleteEmptiesOneLabAndNothingElse(t *testing.T) {
	client := &fakeaws.EC2{Things: append(fakeaws.Lab(1, "lab-a"), others()...)}

	passes := 0
	for {
		left, err := Delete(ctx, client, "lab-a")
		if err != nil {
			t.Fatalf("pass %d: %v", passes, err)
		}
		if passes++; len(left) == 0 {
			break
		}
		if passes > 10 {
			t.Fatalf("still there after %d passes: %v", passes, left)
		}
	}
	// The machine and the peering take a while, so what they use is refused at first
	if passes < 2 {
		t.Error("everything went in one pass, so this did not test repeating")
	}

	want := (&fakeaws.EC2{Things: others()}).IDs()
	if got := client.IDs(); !slices.Equal(sorted(got...), sorted(want...)) {
		t.Errorf("left in the account:\n%v\nwant:\n%v", got, want)
	}

	if left, err := Delete(ctx, client, "lab-a"); len(left) > 0 || err != nil {
		t.Errorf("deleting a lab that is gone gave %v, %v", left, err)
	}
}

// A killed image build goes away. The images, the labs and older things stay.
func TestDeleteImageBuild(t *testing.T) {
	build := fakeaws.Lab(1, "build") // has the same kinds of things, wired the same way
	build = build[:len(build)-1]     // but no route in the hub
	for _, thing := range build {
		if thing.Tags != nil {
			thing.Tags = map[string]string{"project": "no-way-out", "layer": "image"}
		}
	}
	image := map[string]string{"project": "no-way-out", "layer": "image"}
	keep := append(fakeaws.Lab(2, "lab-b"),
		&fakeaws.Thing{Type: "image", ID: "ami-base", Tags: image},
		&fakeaws.Thing{Type: "snapshot", ID: "snap-base", Tags: image},
		&fakeaws.Thing{Type: "vpc", ID: "vpc-old"},
	)
	want := (&fakeaws.EC2{Things: keep}).IDs()
	client := &fakeaws.EC2{Things: append(build, keep...)}

	var left []Resource
	var err error
	for range 10 {
		if left, err = DeleteImageBuild(ctx, client); err != nil {
			t.Fatal(err)
		}
	}
	if got := client.IDs(); len(left) > 0 || !slices.Equal(sorted(got...), sorted(want...)) {
		t.Errorf("says %v is left, and in the account is\n%v\nwant\n%v", left, got, want)
	}
}

func TestLists(t *testing.T) {
	client := &fakeaws.EC2{Things: append(fakeaws.Lab(1, "lab-a"), others()...)}

	lab, err := List(ctx, client, "lab-a")
	if err != nil {
		t.Fatal(err)
	}
	// With the untagged network card and the route in the hub, without what AWS deletes with
	// the network. Rules are not listed: they are part of their group.
	want := sorted("dopt-lab-a", "eni-i-lab-a", "eni-loose-lab-a", "i-lab-a",
		"igw-lab-a", "nis-lab-a", "nisa-lab-a", "pcx-lab-a", "rtb-hub 10.20.1.0/24", "rtb-lab-a", "sg1-lab-a", "sg2-lab-a", "subnet-lab-a", "vol-loose-lab-a", "vol-root-lab-a", "vpc-lab-a")
	if got := ids(lab); !slices.Equal(got, want) {
		t.Errorf("lab-a is\n%v\nwant\n%v", got, want)
	}
	for _, r := range lab {
		if r.LabID != "lab-a" || r.Layer != "lab" {
			t.Errorf("%s is in lab %q and layer %q", r, r.LabID, r.Layer)
		}
	}

	project, err := ListProject(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(project), 2*len(lab)+6+7; got != want {
		t.Errorf("the project has %d things, want both labs, 6 of the hub, 6 of the image layer and one without a layer: %v", got, project)
	}

	strangers, err := ListOthers(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	want = sorted("vpc-old", "subnet-old", "sg-old", "rtb-old", "igw-old", "eni-old", "nat-old", "vpce-old", "pcx-old",
		"eipalloc-old", "vol-old", "dopt-old", "snap-old", "vol-shop", "vpc-shop", "subnet-shop", "eni-shop")
	if got := ids(strangers); !slices.Equal(got, want) {
		t.Errorf("not ours:\n%v\nwant\n%v", got, want)
	}
}

// Nine labs expire in the same moment, and nine sweeps run into each other. A tenth lab runs
// on, in the slot of one that was deleted before.
func TestManySweepsAtOnce(t *testing.T) {
	keep := others()
	client := &fakeaws.EC2{Things: slices.Clone(keep)}
	for slot := 1; slot <= 9; slot++ {
		dead := fakeaws.Lab(slot, fmt.Sprintf("dead-%d", slot))
		if slot == 2 { // lab-b is in this slot now, so the route is that one's
			dead = dead[:len(dead)-1]
		}
		client.Things = append(client.Things, dead...)
	}

	var all sync.WaitGroup
	for slot := 1; slot <= 9; slot++ {
		all.Go(func() {
			for range 20 {
				left, err := Delete(ctx, client, fmt.Sprintf("dead-%d", slot))
				if err != nil {
					t.Errorf("slot %d: %v", slot, err)
				}
				if len(left) == 0 {
					return
				}
			}
			t.Errorf("slot %d is not empty after 20 passes", slot)
		})
	}
	all.Wait()

	want := (&fakeaws.EC2{Things: keep}).IDs()
	if got := client.IDs(); !slices.Equal(sorted(got...), sorted(want...)) {
		t.Errorf("left in the account:\n%v\nwant:\n%v", got, want)
	}
}

// If AWS does not answer one question, nobody may read that as "nothing left".
func TestErrorsAreNotSuccess(t *testing.T) {
	refused := errors.New("request limit exceeded")
	for _, call := range methods() {
		if !strings.HasPrefix(call, "Describe") {
			continue
		}
		client := &fakeaws.EC2{Things: fakeaws.Lab(1, "lab-a"), Fail: map[string]error{call: refused}}
		if _, err := Delete(ctx, client, "lab-a"); !errors.Is(err, refused) {
			t.Errorf("%s fails, but Delete says %v", call, err)
		}
		if call == "DescribeSecurityGroupRules" {
			continue // the lists do not need it
		}
		if _, err := List(ctx, client, "lab-a"); !errors.Is(err, refused) {
			t.Errorf("%s fails, but List says %v", call, err)
		}
		if _, err := ListOthers(ctx, client); !errors.Is(err, refused) {
			t.Errorf("%s fails, but ListOthers says %v", call, err)
		}
	}
}

// A delete that AWS refuses for a real reason is reported, and does not stop the rest.
func TestRefusedDeleteIsReported(t *testing.T) {
	refused := errors.New("not authorized")
	client := &fakeaws.EC2{Things: fakeaws.Lab(1, "lab-a"), Fail: map[string]error{"DeleteVolume": refused}}
	var left []Resource
	var err error
	for range 10 {
		left, err = Delete(ctx, client, "lab-a")
	}
	if !errors.Is(err, refused) {
		t.Errorf("got error %v, want the refusal", err)
	}
	if got := ids(left); !slices.Equal(got, []string{"vol-loose-lab-a"}) {
		t.Errorf("left %v, want only the volume", got)
	}
}

// The timer must never delete an image, even one with lab tags. It says so instead.
func TestUnexpectedKindIsLeftAlone(t *testing.T) {
	tags := map[string]string{"project": "no-way-out", "layer": "lab", "lab_id": "lab-a"}
	client := &fakeaws.EC2{Things: []*fakeaws.Thing{{Type: "image", ID: "ami-1", Tags: tags}}}
	left, err := Delete(ctx, client, "lab-a")
	if len(left) != 1 || err == nil || !strings.Contains(err.Error(), "ami-1") {
		t.Errorf("got %v, %v", left, err)
	}
}

func TestLabIDIsNeeded(t *testing.T) {
	// A lab resource without a lab_id must not match an empty name
	client := &fakeaws.EC2{Things: []*fakeaws.Thing{
		{Type: "volume", ID: "vol-1", Tags: map[string]string{"project": "no-way-out", "layer": "lab"}},
	}}
	if _, err := Delete(ctx, client, ""); err == nil || len(client.Things) != 1 {
		t.Errorf("got %v, and %d things left", err, len(client.Things))
	}
}

// A call that the role does not allow would only show up when the timer fires.
func TestJanitorRoleAllowsEveryCall(t *testing.T) {
	policy, err := os.ReadFile("../../terraform/control/janitor_policy.tf")
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range methods() {
		if !strings.Contains(string(policy), `"ec2:`+call+`"`) {
			t.Errorf("terraform/control/janitor_policy.tf does not allow ec2:%s", call)
		}
	}
	if got, want := strings.Count(string(policy), `"ec2:`), len(methods()); got != want {
		t.Errorf("the policy names %d EC2 actions, the code uses %d", got, want)
	}
}

func methods() []string {
	api := reflect.TypeFor[API]()
	var names []string
	for i := range api.NumMethod() {
		names = append(names, api.Method(i).Name)
	}
	return names
}
