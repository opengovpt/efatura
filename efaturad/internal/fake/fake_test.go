package fake_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/opengovpt/efatura"
	"github.com/opengovpt/efatura/efaturad/internal/fake"
)

func TestFakeATServerSeriesLifecycleAndAuth(t *testing.T) {
	f, err := fake.New("599999993/1", "demo")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()

	pub, err := efatura.ParseATPublicKey(f.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	c, err := efatura.NewClient(efatura.Config{
		SeriesURL:   srv.URL,
		FatcoreURL:  srv.URL,
		Username:    "599999993/1",
		Password:    "demo",
		ATPublicKey: pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	reg, err := c.RegisterSeries(ctx, efatura.RegisterSeriesRequest{
		Series: "A2026", SeriesType: "N", DocClass: "SI", DocType: "FT",
		InitialSeq: "1", ExpectedStartDate: "2026-01-01", SoftwareCertNumber: 0, ProcessingMethod: "PI",
	})
	if err != nil || !reg.Result.OK() || reg.Series == nil {
		t.Fatalf("RegisterSeries: %+v, %v", reg, err)
	}
	code := reg.Series.ValidationCode

	q, err := c.QuerySeries(ctx, efatura.QuerySeriesRequest{ValidationCode: code})
	if err != nil || len(q.Series) != 1 || q.Series[0].State != "A" {
		t.Fatalf("QuerySeries: %+v, %v", q, err)
	}

	fin, err := c.FinalizeSeries(ctx, efatura.FinalizeSeriesRequest{
		Series: "A2026", DocClass: "SI", DocType: "FT", ValidationCode: code, LastDocSeq: "10",
	})
	if err != nil || !fin.Result.OK() || fin.Series == nil || fin.Series.State != "F" {
		t.Fatalf("FinalizeSeries: %+v, %v", fin, err)
	}

	// Wrong password produces a SOAP Fault.
	badClient, err := efatura.NewClient(efatura.Config{
		SeriesURL:   srv.URL,
		FatcoreURL:  srv.URL,
		Username:    "599999993/1",
		Password:    "wrong",
		ATPublicKey: pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = badClient.QuerySeries(ctx, efatura.QuerySeriesRequest{})
	var fault *efatura.SOAPFault
	if !errors.As(err, &fault) {
		t.Fatalf("expected SOAPFault for wrong password, got %v", err)
	}
}
