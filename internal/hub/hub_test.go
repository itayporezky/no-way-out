package hub

import (
	"net/netip"
	"os"
	"strings"
	"testing"
)

const full = `{"vpc_id":"vpc-1","route_table_id":"rtb-1","security_group_id":"sg-1",
	"endpoint_id":"eice-1","endpoint_ip":"10.40.0.5","cidr":"10.40.0.0/28"}`

func TestParse(t *testing.T) {
	got, err := Parse([]byte(full))
	want := Book{"vpc-1", "rtb-1", "sg-1", "eice-1", netip.MustParseAddr("10.40.0.5"), netip.MustParsePrefix("10.40.0.0/28")}
	if err != nil || got != want {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestParseRefusesHalfABook(t *testing.T) {
	bad := map[string]string{
		"empty": "", "no JSON": "None", "nothing in it": "{}",
		"address outside the range": strings.Replace(full, "10.40.0.5", "10.20.1.5", 1),
	}
	for _, field := range []string{"vpc_id", "route_table_id", "security_group_id", "endpoint_id", "endpoint_ip", "cidr"} {
		bad["no "+field] = strings.Replace(full, `"`+field+`"`, `"x"`, 1)
	}
	for name, text := range bad {
		if got, err := Parse([]byte(text)); err == nil || got != (Book{}) {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
}

// The layer that writes the parameter and the one that reads it must use the same name
func TestParameterName(t *testing.T) {
	for _, file := range []string{"hub/access.tf", "lab/hub.tf"} {
		code, err := os.ReadFile("../../terraform/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(code), `= "`+Parameter+`"`) {
			t.Errorf("terraform/%s does not use %s", file, Parameter)
		}
	}
}
