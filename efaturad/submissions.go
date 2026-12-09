package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/danielgtaylor/huma/v2"

	"github.com/opengovpt/efatura"
)

const (
	submitTimeout = 60 * time.Second
	maxStoredSubs = 500
)

// Submission is a validated mutating AT request waiting in memory for human confirmation.
type Submission struct {
	ID                string                     `json:"id"`
	Operation         string                     `json:"operation" doc:"AT SOAP operation name."`
	Service           string                     `json:"service" enum:"SeriesWS,fatcorews,DocumentosTransporte"`
	Environment       string                     `json:"environment" doc:"AT target environment (test, prod, or offline)."`
	SHA256            string                     `json:"sha256" doc:"SHA-256 of the exact validated SOAP Body XML."`
	Status            string                     `json:"status" enum:"pending,sending,sent,failed" doc:"pending until confirmed; sent once AT answers; failed if transmission errored."`
	Expires           time.Time                  `json:"expires" doc:"When efaturad drops this in-memory preview."`
	XMLURL            string                     `json:"xmlUrl,omitempty" doc:"Relative URL to inspect the exact SOAP Body XML before confirming; cleared once sent."`
	ConfirmURL        string                     `json:"confirmUrl" doc:"Relative URL where a human POSTs with the approver token to transmit this request to AT."`
	SeriesResponse    *efatura.SeriesResponse    `json:"seriesResponse,omitempty" doc:"AT SeriesWS response, once sent."`
	FatcoreResponse   *efatura.FatcoreResponse   `json:"fatcoreResponse,omitempty" doc:"AT fatcorews response, once sent."`
	TransportResponse *efatura.TransportResponse `json:"transportResponse,omitempty" doc:"AT DocumentosTransporte response (including ATDocCodeID), once sent."`
	Error             string                     `json:"error,omitempty"`
}

type sendResult struct {
	series    *efatura.SeriesResponse
	fatcore   *efatura.FatcoreResponse
	transport *efatura.TransportResponse
}

type submissionEntry struct {
	Submission
	xmlBody []byte
	send    func(ctx context.Context, c *efatura.Client) (sendResult, error)
}

type submissionStore struct {
	mu  sync.Mutex
	m   map[string]*submissionEntry
	ttl time.Duration
}

func newSubmissionStore() *submissionStore {
	return &submissionStore{m: map[string]*submissionEntry{}, ttl: 24 * time.Hour}
}

func (st *submissionStore) sweepLocked() {
	now := time.Now()
	for id, e := range st.m {
		if now.After(e.Expires) && e.Status != "sending" {
			delete(st.m, id)
		}
	}
}

func (st *submissionStore) add(svc, op, env string, xmlBody []byte, send func(context.Context, *efatura.Client) (sendResult, error)) (Submission, error) {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	id := hex.EncodeToString(raw[:])
	sum := sha256.Sum256(xmlBody)

	e := &submissionEntry{
		Submission: Submission{
			ID:          id,
			Operation:   op,
			Service:     svc,
			Environment: env,
			SHA256:      hex.EncodeToString(sum[:]),
			Status:      "pending",
			Expires:     time.Now().Add(st.ttl).UTC().Truncate(time.Second),
			XMLURL:      "/v1/submissions/" + id + "/xml",
			ConfirmURL:  "/v1/submissions/" + id + "/confirm",
		},
		xmlBody: append([]byte(nil), xmlBody...),
		send:    send,
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked()
	if len(st.m) >= maxStoredSubs {
		return Submission{}, huma.Error429TooManyRequests("too many in-memory submission previews; wait for expiry or restart efaturad")
	}
	st.m[id] = e
	return e.Submission, nil
}

func (st *submissionStore) get(id string) (*submissionEntry, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked()
	e, ok := st.m[id]
	if !ok {
		return nil, huma.Error404NotFound("no such submission preview: it may have expired or efaturad restarted")
	}
	cp := *e
	if e.xmlBody != nil {
		cp.xmlBody = append([]byte(nil), e.xmlBody...)
	}
	return &cp, nil
}

func (st *submissionStore) list() []Submission {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked()
	out := make([]Submission, 0, len(st.m))
	for _, e := range st.m {
		out = append(out, e.Submission)
	}
	slices.SortFunc(out, func(a, b Submission) int {
		if c := b.Expires.Compare(a.Expires); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

func (st *submissionStore) take(id string) (*submissionEntry, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.sweepLocked()
	e, ok := st.m[id]
	if !ok {
		return nil, huma.Error404NotFound("no such submission preview: it may have expired or efaturad restarted")
	}
	if e.Status != "pending" {
		return nil, huma.Error409Conflict("this submission is " + e.Status + "; a submission can only be confirmed once")
	}
	e.Status = "sending"
	cp := *e
	return &cp, nil
}

func (st *submissionStore) finish(id string, res sendResult, err error) Submission {
	st.mu.Lock()
	defer st.mu.Unlock()
	e, ok := st.m[id]
	if !ok {
		return Submission{ID: id, Status: "failed", Error: "submission expired while sending"}
	}
	e.xmlBody = nil
	e.XMLURL = ""
	if err != nil {
		e.Status = "failed"
		e.Error = err.Error()
	} else {
		e.Status = "sent"
		e.SeriesResponse = res.series
		e.FatcoreResponse = res.fatcore
		e.TransportResponse = res.transport
	}
	return e.Submission
}

func (s *service) envLabel() string {
	if s.client == nil {
		return "offline"
	}
	if s.env == "" {
		return string(efatura.EnvTest)
	}
	return string(s.env)
}

type submissionOut struct {
	Body Submission
}

func (s *service) prepare(svc, op string, marshal func() ([]byte, error), send func(context.Context, *efatura.Client) (sendResult, error)) (*submissionOut, error) {
	xmlBody, err := marshal()
	if err != nil {
		return nil, err
	}
	sub, err := s.submissions.add(svc, op, s.envLabel(), xmlBody, send)
	if err != nil {
		return nil, err
	}
	return &submissionOut{Body: sub}, nil
}

func (s *service) registerSubmissions() {
	subTags := []string{"Submissions"}
	seriesTags := []string{"SeriesWS"}
	fatcoreTags := []string{"fatcorews"}
	transportTags := []string{"DocumentosTransporte"}

	// ---- SeriesWS mutating operations (3) ----
	type regSeriesIn struct {
		Body efatura.RegisterSeriesRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-register-series",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/series/register",
		Tags:        seriesTags,
		Summary:     "Prepare a SeriesWS registarSerie submission",
		Description: "Validates a RegisterSeriesRequest against AT's WSDL rules and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *regSeriesIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("SeriesWS", "registarSerie", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.RegisterSeries(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{series: &r}, nil
		})
	})

	type finSeriesIn struct {
		Body efatura.FinalizeSeriesRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-finalize-series",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/series/finalize",
		Tags:        seriesTags,
		Summary:     "Prepare a SeriesWS finalizarSerie submission",
		Description: "Validates a FinalizeSeriesRequest and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *finSeriesIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("SeriesWS", "finalizarSerie", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.FinalizeSeries(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{series: &r}, nil
		})
	})

	type cancelSeriesIn struct {
		Body efatura.CancelSeriesRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-cancel-series",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/series/cancel",
		Tags:        seriesTags,
		Summary:     "Prepare a SeriesWS anularSerie submission",
		Description: "Validates a CancelSeriesRequest (confirmNotIssued must be true) and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *cancelSeriesIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("SeriesWS", "anularSerie", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.CancelSeries(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{series: &r}, nil
		})
	})

	// ---- fatcorews mutating operations (9) ----
	type regInvIn struct {
		Body efatura.RegisterInvoiceRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-register-invoice",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/invoices/register",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews RegisterInvoice submission",
		Description: "Validates an invoice against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *regInvIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "RegisterInvoice", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.RegisterInvoice(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type chgInvIn struct {
		Body efatura.ChangeInvoiceStatusRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-change-invoice-status",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/invoices/status",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews ChangeInvoiceStatus submission",
		Description: "Validates an invoice status change against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *chgInvIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "ChangeInvoiceStatus", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.ChangeInvoiceStatus(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type delInvIn struct {
		Body efatura.DeleteInvoiceRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-delete-invoice",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/invoices/delete",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews DeleteInvoice submission",
		Description: "Validates an invoice deletion request against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *delInvIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "DeleteInvoice", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.DeleteInvoice(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type regWorkIn struct {
		Body efatura.RegisterWorkRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-register-work",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/works/register",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews RegisterWork submission",
		Description: "Validates a work/conference document against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *regWorkIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "RegisterWork", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.RegisterWork(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type chgWorkIn struct {
		Body efatura.ChangeWorkStatusRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-change-work-status",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/works/status",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews ChangeWorkStatus submission",
		Description: "Validates a work document status change against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *chgWorkIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "ChangeWorkStatus", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.ChangeWorkStatus(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type delWorkIn struct {
		Body efatura.DeleteWorkRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-delete-work",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/works/delete",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews DeleteWork submission",
		Description: "Validates a work document deletion request against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *delWorkIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "DeleteWork", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.DeleteWork(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type regPayIn struct {
		Body efatura.RegisterPaymentRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-register-payment",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/payments/register",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews RegisterPayment submission",
		Description: "Validates a cash-VAT payment receipt against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *regPayIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "RegisterPayment", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.RegisterPayment(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type chgPayIn struct {
		Body efatura.ChangePaymentStatusRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-change-payment-status",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/payments/status",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews ChangePaymentStatus submission",
		Description: "Validates a payment receipt status change against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *chgPayIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "ChangePaymentStatus", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.ChangePaymentStatus(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	type delPayIn struct {
		Body efatura.DeletePaymentRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-delete-payment",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/payments/delete",
		Tags:        fatcoreTags,
		Summary:     "Prepare a fatcorews DeletePayment submission",
		Description: "Validates a payment receipt deletion request against Fatcorews.wsdl and returns a preview awaiting human confirmation.",
	}, true, false, false, func(ctx context.Context, in *delPayIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("fatcorews", "DeletePayment", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.DeletePayment(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{fatcore: &r}, nil
		})
	})

	// ---- DocumentosTransporte mutating operation (1) ----
	type sendTransportIn struct {
		Body efatura.SendTransportDocRequest
	}
	add(s, huma.Operation{
		OperationID: "prepare-send-transport-doc",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/transport/send",
		Tags:        transportTags,
		Summary:     "Prepare an AT DocumentosTransporte submission",
		Description: "Validates a transport guide (GR, GT, GA, GC, GD) against documentosTransporte.wsdl and returns a preview awaiting human confirmation to obtain an ATDocCodeID.",
	}, true, false, false, func(ctx context.Context, in *sendTransportIn) (*submissionOut, error) {
		req := in.Body
		return s.prepare("DocumentosTransporte", "envioDocumentoTransporte", req.MarshalXMLBody, func(ctx context.Context, c *efatura.Client) (sendResult, error) {
			r, err := c.SendTransportDoc(ctx, req)
			if err != nil {
				return sendResult{}, err
			}
			return sendResult{transport: &r}, nil
		})
	})

	// ---- Submission lifecycle & human confirmation ----
	type listSubsOut struct {
		Body struct {
			Submissions []Submission `json:"submissions"`
		}
	}
	add(s, huma.Operation{
		OperationID: "list-submissions",
		Method:      http.MethodGet,
		Path:        "/v1/submissions",
		Tags:        subTags,
		Summary:     "List prepared AT submissions",
		Description: "Lists in-memory prepared submissions (pending, sent or failed), newest first.",
	}, true, true, false, func(ctx context.Context, _ *struct{}) (*listSubsOut, error) {
		out := &listSubsOut{}
		out.Body.Submissions = s.submissions.list()
		return out, nil
	})

	type idIn struct {
		ID string `path:"id" json:"id" doc:"Submission preview ID."`
	}
	add(s, huma.Operation{
		OperationID: "get-submission",
		Method:      http.MethodGet,
		Path:        "/v1/submissions/{id}",
		Tags:        subTags,
		Summary:     "Get one prepared submission and its AT response",
		Description: "Returns status, SHA-256, AT response (once confirmed) or error for one submission preview.",
	}, true, true, false, func(ctx context.Context, in *idIn) (*submissionOut, error) {
		e, err := s.submissions.get(in.ID)
		if err != nil {
			return nil, err
		}
		return &submissionOut{Body: e.Submission}, nil
	})

	type xmlOut struct {
		ContentType string `header:"Content-Type"`
		Body        []byte
	}
	add(s, huma.Operation{
		OperationID: "get-submission-xml",
		Method:      http.MethodGet,
		Path:        "/v1/submissions/{id}/xml",
		Tags:        subTags,
		Summary:     "Download the validated SOAP Body XML for a pending submission",
		Description: "Allows a human to inspect the exact SOAP Body XML before confirming. Cleared once sent. Not an MCP tool.",
		Responses: map[string]*huma.Response{
			"200": {
				Description: "Validated SOAP Body XML",
				Content: map[string]*huma.MediaType{
					"application/xml": {Schema: &huma.Schema{Type: "string"}},
				},
			},
		},
	}, false, true, false, func(ctx context.Context, in *idIn) (*xmlOut, error) {
		e, err := s.submissions.get(in.ID)
		if err != nil {
			return nil, err
		}
		if e.xmlBody == nil {
			return nil, huma.Error404NotFound("the XML was cleared after sending")
		}
		return &xmlOut{ContentType: "application/xml; charset=utf-8", Body: e.xmlBody}, nil
	})

	add(s, huma.Operation{
		OperationID: "confirm-submission",
		Method:      http.MethodPost,
		Path:        "/v1/submissions/{id}/confirm",
		Tags:        subTags,
		Summary:     "Confirm and transmit a prepared submission to AT",
		Description: "Requires the human approver token. Sends the validated SOAP request to AT once and records AT's response. Never exposed as an MCP tool.",
		Metadata:    map[string]any{approveMeta: true},
	}, false, false, true, func(ctx context.Context, in *idIn) (*submissionOut, error) {
		c, err := s.requireATClient()
		if err != nil {
			return nil, err
		}
		e, err := s.submissions.take(in.ID)
		if err != nil {
			return nil, err
		}
		// Run to completion even if caller disconnects so AT's response is never lost.
		sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), submitTimeout)
		defer cancel()
		s.log.Info("sending confirmed AT submission", "id", e.ID, "service", e.Service, "operation", e.Operation, "sha256", e.SHA256)
		res, sendErr := e.send(sendCtx, c)
		sub := s.submissions.finish(e.ID, res, sendErr)
		return &submissionOut{Body: sub}, nil
	})
}
