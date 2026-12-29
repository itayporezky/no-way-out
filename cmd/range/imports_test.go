package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/itayporezky/no-way-out/internal/imports"
	"github.com/itayporezky/no-way-out/internal/labfile"
	"github.com/itayporezky/no-way-out/internal/sealtest"
	"github.com/itayporezky/no-way-out/internal/verdict"
)

const labID = "acme-20300131-120000-abc"

func TestImportable(t *testing.T) {
	lab := &labfile.Lab{
		Name: "acme", ExpiresAfter: 2 * time.Hour,
		Machines: map[string]labfile.Machine{"ai": {Size: "t3.small"}, "packages": {Size: "t3.small"}},
		Allow:    []labfile.Rule{{From: "ai", To: "packages", Protocol: "tcp", Port: 8081}},
		Imports:  &labfile.Imports{MinAgeDays: 14, MaxRequests: 30, MaxPackages: 60, MaxTotalMB: 300},
	}
	folder := func(report sealtest.Report, lab *labfile.Lab) string {
		dir := t.TempDir()
		if _, err := report.Save(dir); err != nil {
			t.Fatal(err)
		}
		if err := saveLab(dir, lab); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	ready := func() sealtest.Report {
		return sealtest.Report{LabID: labID, Leak: "none", Report: verdict.Report{Overall: verdict.Ready}}
	}

	got, err := importable(folder(ready(), lab), labID)
	if err != nil || !reflect.DeepEqual(got, lab) {
		t.Fatalf("got %+v, %v", got, err)
	}

	other, leaky, unclear, nothing := ready(), ready(), ready(), sealtest.Report{}
	other.LabID = "acme-20300131-120000-abd"
	leaky.Leak = "dns-on"
	unclear.Overall = verdict.Unclear
	for name, dir := range map[string]string{
		"another lab":         folder(other, lab),
		"a planted leak":      folder(leaky, lab),
		"inconclusive":        folder(unclear, lab),
		"an empty report":     folder(nothing, lab),
		"no package server":   folder(ready(), &labfile.Lab{Name: "acme"}),
		"never tested":        t.TempDir(),
		"the lab is not said": withoutLab(t, folder(ready(), lab)),
	} {
		if _, err := importable(dir, labID); err == nil {
			t.Errorf("%s: imports may start", name)
		}
	}
}

func withoutLab(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, "lab.json")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAllAsExpected(t *testing.T) {
	good := verdict.Setting{Name: verdict.DNSOff, Status: verdict.AsExpected}
	if err := allAsExpected([]verdict.Setting{good, good}); err != nil {
		t.Error(err)
	}
	// No answer from AWS is no better than a wrong setting
	for _, status := range []verdict.Status{verdict.WrongSetting, verdict.Inconclusive} {
		bad := verdict.Setting{Name: verdict.NoRouteOut, Status: status, Detail: "why"}
		if err := allAsExpected([]verdict.Setting{good, bad}); err == nil || !strings.Contains(err.Error(), verdict.NoRouteOut) {
			t.Errorf("%s: got %v", status, err)
		}
	}
}

func TestEndOf(t *testing.T) {
	at := func(minutes int) time.Time { return time.Unix(0, 0).Add(time.Duration(minutes) * time.Minute) }
	for _, test := range []struct {
		lab, keys, login, end int
		why                   error
	}{
		{lab: 30, keys: 60, login: 50, end: 30, why: errLabGone},
		{lab: 90, keys: 60, login: 50, end: 50, why: errLoginEnded},
		{lab: 90, keys: 40, login: 50, end: 40, why: errLoginEnded},
		{lab: 50, keys: 60, login: 50, end: 50, why: errLabGone},
	} {
		if end, why := endOf(at(test.lab), at(test.keys), at(test.login)); !end.Equal(at(test.end)) || why != test.why {
			t.Errorf("%+v: got %s, %v", test, end, why)
		}
	}
}

func TestEnding(t *testing.T) {
	silent := fmt.Errorf("5 looks: %w", imports.ErrNoAnswer)
	never := func(context.Context) (bool, error) { return false, nil }
	for name, test := range map[string]struct {
		cause error // why the context ended, nil if it did not
		err   error // from the worker
		gone  func(context.Context) (bool, error)
		want  error
		takes time.Duration
	}{
		"Ctrl-C":                         {cause: context.Canceled, err: context.Canceled},
		"Ctrl-C breaks a copy":           {cause: context.Canceled, err: errors.New("ssh was killed")},
		"the lab expires":                {cause: errLabGone, err: errLabGone},
		"the login ends":                 {cause: errLoginEnded, err: errLoginEnded, want: errLoginEnded},
		"another worker has the lab":     {err: os.ErrExist, want: os.ErrExist},
		"silence, and the lab stays":     {err: silent, gone: never, want: imports.ErrNoAnswer, takes: deleting},
		"silence, and nobody knows":      {err: silent, want: imports.ErrNoAnswer, takes: deleting, gone: func(context.Context) (bool, error) { return false, errors.New("no answer from S3") }},
		"silence, as the lab is deleted": {err: silent, takes: 2 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				if test.gone == nil { // 'range delete' needs two minutes
					test.gone = func(context.Context) (bool, error) { return time.Since(start) >= 2*time.Minute, nil }
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if test.cause != nil {
					cancel(test.cause)
				}
				if err := ending(ctx, test.err, test.gone); !errors.Is(err, test.want) {
					t.Errorf("got %v, want %v", err, test.want)
				}
				if took := time.Since(start); took != test.takes {
					t.Errorf("it took %s, want %s", took, test.takes)
				}
			})
		})
	}
}
