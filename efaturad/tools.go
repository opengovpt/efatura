package main

import (
	"context"
	"net/http"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/efatura"
)

func (s *service) registerTools() {
	listTags := []string{"Lists"}
	toolTags := []string{"Tools"}
	seriesTags := []string{"SeriesWS"}

	type listNamesOut struct {
		Body struct {
			Lists []string `json:"lists" doc:"Available AT code table names."`
		}
	}
	add(s, huma.Operation{
		OperationID: "list-codes",
		Method:      http.MethodGet,
		Path:        "/v1/lists",
		Tags:        listTags,
		Summary:     "List available AT code tables",
		Description: "Returns the names of every official AT code table (series types, document classes, invoice/work/payment types, VAT exemption M-codes, tax regions, SAF-T versions).",
	}, true, true, false, func(ctx context.Context, _ *struct{}) (*listNamesOut, error) {
		out := &listNamesOut{}
		out.Body.Lists = efatura.ListNames()
		return out, nil
	})

	type getListIn struct {
		Name string `path:"name" json:"name" doc:"Code table name from list-codes (e.g. tax_exemption_codes, invoice_types, doc_classes)."`
	}
	type getListOut struct {
		Body struct {
			Name  string         `json:"name"`
			Codes []efatura.Code `json:"codes"`
		}
	}
	add(s, huma.Operation{
		OperationID: "get-list",
		Method:      http.MethodGet,
		Path:        "/v1/lists/{name}",
		Tags:        listTags,
		Summary:     "Get one AT code table",
		Description: "Returns all official codes and descriptions in the named AT code table.",
	}, true, true, false, func(ctx context.Context, in *getListIn) (*getListOut, error) {
		codes, ok := efatura.List(in.Name)
		if !ok {
			return nil, huma.Error404NotFound("unknown code list name; call list-codes to see valid names")
		}
		out := &getListOut{}
		out.Body.Name = in.Name
		out.Body.Codes = codes
		return out, nil
	})

	type validateNIFIn struct {
		Body struct {
			NIF string `json:"nif" doc:"9-digit Portuguese NIF to validate."`
		}
	}
	type validateNIFOut struct {
		Body struct {
			Valid           bool `json:"valid"`
			ConsumidorFinal bool `json:"consumidorFinal" doc:"True when the NIF is 999999990 (unidentified final consumer)."`
		}
	}
	add(s, huma.Operation{
		OperationID: "validate-nif",
		Method:      http.MethodPost,
		Path:        "/v1/tools/nif/validate",
		Tags:        toolTags,
		Summary:     "Validate a Portuguese NIF",
		Description: "Checks prefix rules and the mod-11 check digit for a 9-digit Portuguese NIF.",
	}, true, true, false, func(ctx context.Context, in *validateNIFIn) (*validateNIFOut, error) {
		out := &validateNIFOut{}
		out.Body.Valid = efatura.ValidNIF(in.Body.NIF)
		out.Body.ConsumidorFinal = in.Body.NIF == efatura.ConsumidorFinal
		return out, nil
	})

	type formatATCUDIn struct {
		Body struct {
			ValidationCode string `json:"validationCode,omitempty" doc:"8-character AT series validation code, or empty/'0' if not yet communicated."`
			Sequence       uint64 `json:"sequence" minimum:"1" doc:"Positive document sequence number inside the series."`
		}
	}
	type formatATCUDOut struct {
		Body struct {
			ATCUD   string `json:"atcud" doc:"Formatted ATCUD value (<ValidationCode>-<Sequence>)."`
			Display string `json:"display" doc:"Printable document label (ATCUD:<value>)."`
		}
	}
	add(s, huma.Operation{
		OperationID: "format-atcud",
		Method:      http.MethodPost,
		Path:        "/v1/tools/atcud/format",
		Tags:        toolTags,
		Summary:     "Format a Portaria 195/2020 ATCUD",
		Description: "Formats and validates an ATCUD identifier from an AT series validation code and document sequence number.",
	}, true, true, false, func(ctx context.Context, in *formatATCUDIn) (*formatATCUDOut, error) {
		atcud, err := efatura.FormatATCUD(in.Body.ValidationCode, in.Body.Sequence)
		if err != nil {
			return nil, huma.Error422UnprocessableEntity(err.Error())
		}
		out := &formatATCUDOut{}
		out.Body.ATCUD = atcud
		out.Body.Display = "ATCUD:" + atcud
		return out, nil
	})

	type encodeQRIn struct {
		Body efatura.QRCode
	}
	type encodeQROut struct {
		Body struct {
			Payload string `json:"payload" doc:"Canonical '*'-delimited Portaria 195/2020 fiscal QR code string."`
		}
	}
	add(s, huma.Operation{
		OperationID: "encode-qrcode",
		Method:      http.MethodPost,
		Path:        "/v1/tools/qrcode/encode",
		Tags:        toolTags,
		Summary:     "Encode a Portaria 195/2020 fiscal QR code",
		Description: "Validates fiscal document fields and encodes the canonical '*'-delimited AT QR code string.",
	}, true, true, false, func(ctx context.Context, in *encodeQRIn) (*encodeQROut, error) {
		payload, err := in.Body.Encode()
		if err != nil {
			return nil, err
		}
		out := &encodeQROut{}
		out.Body.Payload = payload
		return out, nil
	})

	type parseQRIn struct {
		Body struct {
			Payload string `json:"payload" doc:"Raw '*'-delimited AT fiscal QR code string."`
		}
	}
	type parseQROut struct {
		Body efatura.QRCode
	}
	add(s, huma.Operation{
		OperationID: "parse-qrcode",
		Method:      http.MethodPost,
		Path:        "/v1/tools/qrcode/parse",
		Tags:        toolTags,
		Summary:     "Parse and validate a Portaria 195/2020 fiscal QR code",
		Description: "Parses an AT fiscal QR code string into structured fields and validates every field.",
	}, true, true, false, func(ctx context.Context, in *parseQRIn) (*parseQROut, error) {
		qr, err := efatura.ParseQRCode(in.Body.Payload)
		if err != nil {
			return nil, err
		}
		return &parseQROut{Body: qr}, nil
	})

	type querySeriesIn struct {
		Body efatura.QuerySeriesRequest
	}
	type querySeriesOut struct {
		Body efatura.QuerySeriesResponse
	}
	add(s, huma.Operation{
		OperationID: "query-series",
		Method:      http.MethodPost,
		Path:        "/v1/series/query",
		Tags:        seriesTags,
		Summary:     "Query communicated series in AT SeriesWS",
		Description: "Read-only call to AT SeriesWS consultarSeries. All filter fields are optional.",
	}, true, true, true, func(ctx context.Context, in *querySeriesIn) (*querySeriesOut, error) {
		c, err := s.requireATClient()
		if err != nil {
			return nil, err
		}
		resp, err := c.QuerySeries(ctx, in.Body)
		if err != nil {
			return nil, err
		}
		return &querySeriesOut{Body: resp}, nil
	})
}
