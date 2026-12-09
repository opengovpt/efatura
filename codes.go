package efatura

import "slices"

// Official AT code tables from Comunicacao_Series.wsdl, Fatcorews.wsdl,
// SAF-T (PT) 1.04_01 and Portaria n.º 195/2020.

// SeriesTypes are the allowed values for SeriesWS tipoSerie.
var SeriesTypes = []Code{
	{"N", "Normal"},
	{"F", "Formação"},
	{"R", "Recuperação"},
}

// DocClasses are the allowed values for SeriesWS classeDoc.
var DocClasses = []Code{
	{"SI", "Faturas e documentos retificativos"},
	{"MG", "Documentos de movimentação de mercadorias"},
	{"WD", "Documentos de conferência"},
	{"PY", "Recibos"},
}

// SeriesDocTypesByClass maps each SeriesWS classeDoc to its allowed tipoDoc values.
var SeriesDocTypesByClass = map[string][]Code{
	"SI": {
		{"FT", "Fatura"},
		{"FS", "Fatura simplificada"},
		{"FR", "Fatura-recibo"},
		{"ND", "Nota de débito"},
		{"NC", "Nota de crédito"},
	},
	"MG": {
		{"GR", "Guia de remessa"},
		{"GT", "Guia de transporte"},
		{"GA", "Guia de movimentação de ativos fixos próprios"},
		{"GC", "Guia de consignação"},
		{"GD", "Guia ou nota de devolução"},
	},
	"WD": {
		{"CM", "Consultas de mesa"},
		{"CC", "Crédito de consignação"},
		{"FC", "Fatura de consignação (art. 38.º CIVA)"},
		{"FO", "Folhas de obra"},
		{"NE", "Nota de encomenda"},
		{"OU", "Outros"},
		{"OR", "Orçamentos"},
		{"PF", "Pró-forma"},
		{"DC", "Documentos emitidos que sejam suscetíveis de apresentação ao cliente para conferência de entrega de mercadorias ou da prestação de serviços"},
		{"RP", "Prémio ou recibo de prémio"},
		{"RE", "Estorno ou recibo de estorno"},
		{"CS", "Imputação a co-seguradoras"},
		{"LD", "Imputação a co-seguradora líder"},
		{"RA", "Resseguro aceite"},
	},
	"PY": {
		{"RC", "Recibo emitido no âmbito do regime de IVA de Caixa"},
		{"RG", "Outros recibos emitidos"},
	},
}

// ProcessingMethods are the allowed values for SeriesWS meioProcessamento.
var ProcessingMethods = []Code{
	{"PI", "Programa informático de faturação"},
	{"PF", "Portal das Finanças"},
	{"OM", "Outros meios eletrónicos"},
}

// SeriesStates are the allowed values for SeriesWS estado.
var SeriesStates = []Code{
	{"A", "Ativa"},
	{"N", "Anulada"},
	{"F", "Finalizada"},
}

// CancelReasons are the allowed values for SeriesWS anularSerie motivo.
var CancelReasons = []Code{
	{"ER", "Anulada por erro"},
}

// InvoiceTypes are the allowed InvoiceType values in Fatcorews.wsdl.
var InvoiceTypes = []Code{
	{"FT", "Fatura"},
	{"NC", "Nota de crédito"},
	{"ND", "Nota de débito"},
	{"FS", "Fatura simplificada"},
	{"FR", "Fatura-recibo"},
	{"RP", "Prémio ou recibo de prémio (seguros)"},
	{"RE", "Estorno ou recibo de estorno (seguros)"},
	{"CS", "Imputação a co-seguradoras (seguros)"},
	{"LD", "Imputação a co-seguradora líder (seguros)"},
	{"RA", "Resseguro aceite (seguros)"},
}

// WorkTypes are the allowed WorkType values in Fatcorews.wsdl.
var WorkTypes = []Code{
	{"CM", "Consultas de mesa"},
	{"CC", "Crédito de consignação"},
	{"FC", "Fatura de consignação (art. 38.º CIVA)"},
	{"FO", "Folhas de obra"},
	{"NE", "Nota de encomenda"},
	{"OU", "Outros"},
	{"OR", "Orçamentos"},
	{"PF", "Pró-forma"},
	{"RP", "Prémio ou recibo de prémio (seguros)"},
	{"RE", "Estorno ou recibo de estorno (seguros)"},
	{"CS", "Imputação a co-seguradoras (seguros)"},
	{"LD", "Imputação a co-seguradora líder (seguros)"},
	{"RA", "Resseguro aceite (seguros)"},
}

// PaymentTypes are the allowed PaymentType values in Fatcorews.wsdl.
var PaymentTypes = []Code{
	{"RC", "Recibo emitido no âmbito do regime de IVA de Caixa"},
}

// InvoiceStatuses are the allowed DocumentStatus.InvoiceStatus values in RegisterInvoiceRequest.
var InvoiceStatuses = []Code{
	{"N", "Normal"},
	{"A", "Anulado"},
	{"F", "Faturado"},
	{"S", "Autofaturado"},
}

// NewInvoiceStatuses are the allowed InvoiceStatus values in ChangeInvoiceStatusRequest.
var NewInvoiceStatuses = []Code{
	{"N", "Normal"},
	{"A", "Anulado"},
	{"F", "Faturado"},
}

// WorkStatuses are the allowed WorkStatus values in Fatcorews.wsdl.
var WorkStatuses = []Code{
	{"N", "Normal"},
	{"A", "Anulado"},
	{"F", "Faturado"},
}

// PaymentStatuses are the allowed PaymentStatus values in Fatcorews.wsdl.
var PaymentStatuses = []Code{
	{"N", "Normal"},
	{"A", "Anulado"},
}

// MovementTypes are the allowed MovementType values in documentosTransporte.wsdl.
var MovementTypes = []Code{
	{"GR", "Guia de remessa"},
	{"GT", "Guia de transporte"},
	{"GA", "Guia de movimentação de ativos fixos próprios"},
	{"GC", "Guia de consignação"},
	{"GD", "Guia ou nota de devolução"},
}

// MovementStatuses are the allowed MovementStatus values in documentosTransporte.wsdl.
var MovementStatuses = []Code{
	{"N", "Normal"},
	{"T", "Por conta de terceiros"},
	{"A", "Documento anulado"},
}

// DebitCreditIndicators are the allowed DebitCreditIndicator values in Fatcorews.wsdl.
var DebitCreditIndicators = []Code{
	{"D", "Débito"},
	{"C", "Crédito"},
}

// TaxTypes are the allowed TaxType values in Fatcorews.wsdl.
var TaxTypes = []Code{
	{"IVA", "Imposto sobre o Valor Acrescentado"},
	{"IS", "Imposto do Selo"},
	{"NS", "Não sujeito a IVA ou IS"},
}

// TaxCodes are the standard SAF-T (PT) / fatcorews TaxCode values.
var TaxCodes = []Code{
	{"RED", "Taxa reduzida"},
	{"INT", "Taxa intermédia"},
	{"NOR", "Taxa normal"},
	{"ISE", "Isenta"},
	{"OUT", "Outros"},
	{"NS", "Não sujeito"},
	{"NA", "Não aplicável"},
}

// TaxRegions are the Portuguese fiscal spaces for TaxCountryRegion and QR code fields I1/J1/K1.
var TaxRegions = []Code{
	{"PT", "Portugal Continental"},
	{"PT-AC", "Região Autónoma dos Açores"},
	{"PT-MA", "Região Autónoma da Madeira"},
}

// WithholdingTaxTypes are the allowed WithholdingTaxType values in Fatcorews.wsdl.
var WithholdingTaxTypes = []Code{
	{"IRS", "Imposto sobre o Rendimento das Pessoas Singulares"},
	{"IRC", "Imposto sobre o Rendimento das Pessoas Coletivas"},
	{"IS", "Imposto do Selo"},
}

// AuditFileVersions are the allowed AuditFileVersion values in Fatcorews.wsdl.
var AuditFileVersions = []Code{
	{"1.04_01", "SAF-T (PT) 1.04_01"},
	{"1.03_01", "SAF-T (PT) 1.03_01"},
	{"1.02_01", "SAF-T (PT) 1.02_01"},
	{"1.01_01", "SAF-T (PT) 1.01_01"},
	{"1.00_01", "SAF-T (PT) 1.00_01"},
	{"inexistente", "Software sem exportação SAF-T"},
}

// TaxExemptionCodes are the official AT VAT exemption and non-liquidation reason codes
// (Tabela de códigos de motivo de isenção ou não liquidação de IVA).
var TaxExemptionCodes = []Code{
	{"M01", "Artigo 16.º, n.º 6 do CIVA"},
	{"M02", "Artigo 6.º do Decreto-Lei n.º 198/90, de 19 de junho"},
	{"M04", "Isento artigo 13.º do CIVA"},
	{"M05", "Isento artigo 14.º do CIVA"},
	{"M06", "Isento artigo 15.º do CIVA"},
	{"M07", "Isento artigo 9.º do CIVA"},
	{"M09", "IVA - não confere direito a dedução"},
	{"M10", "IVA - regime de isenção (artigo 53.º do CIVA)"},
	{"M11", "Regime particular do tabaco"},
	{"M12", "Regime da margem de lucro - Agências de viagens"},
	{"M13", "Regime da margem de lucro - Bens em segunda mão"},
	{"M14", "Regime da margem de lucro - Objetos de arte"},
	{"M15", "Regime da margem de lucro - Objetos de coleção e antiguidades"},
	{"M16", "Isento artigo 14.º do RITI"},
	{"M19", "Outras isenções temporárias determinadas em diploma próprio"},
	{"M20", "IVA - regime forfetário"},
	{"M21", "IVA - não confere direito à dedução (ou expressão similar)"},
	{"M25", "Mercadorias à consignação"},
	{"M26", "Isenção de IVA com direito à dedução no cabaz alimentar"},
	{"M30", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea i) do CIVA)"},
	{"M31", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea j) do CIVA)"},
	{"M32", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea l) do CIVA)"},
	{"M33", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea m) do CIVA)"},
	{"M34", "IVA - autoliquidação (artigo 2.º, n.º 1, alínea n) do CIVA)"},
	{"M40", "IVA - autoliquidação (artigo 6.º, n.º 6, alínea a) do CIVA, a contrário)"},
	{"M41", "IVA - autoliquidação (artigo 8.º, n.º 3 do RITI)"},
	{"M42", "IVA - autoliquidação (Decreto-Lei n.º 21/2007, de 29 de janeiro)"},
	{"M43", "IVA - autoliquidação (Decreto-Lei n.º 362/99, de 16 de setembro)"},
	{"M99", "Não sujeito ou não tributado"},
}

// allLists indexes every published code table by its API name.
var allLists = map[string][]Code{
	"series_types":            SeriesTypes,
	"doc_classes":             DocClasses,
	"series_doc_types_si":     SeriesDocTypesByClass["SI"],
	"series_doc_types_mg":     SeriesDocTypesByClass["MG"],
	"series_doc_types_wd":     SeriesDocTypesByClass["WD"],
	"series_doc_types_py":     SeriesDocTypesByClass["PY"],
	"processing_methods":      ProcessingMethods,
	"series_states":           SeriesStates,
	"cancel_reasons":          CancelReasons,
	"invoice_types":           InvoiceTypes,
	"work_types":              WorkTypes,
	"payment_types":           PaymentTypes,
	"invoice_statuses":        InvoiceStatuses,
	"new_invoice_statuses":    NewInvoiceStatuses,
	"work_statuses":           WorkStatuses,
	"payment_statuses":        PaymentStatuses,
	"movement_types":          MovementTypes,
	"movement_statuses":       MovementStatuses,
	"debit_credit_indicators": DebitCreditIndicators,
	"tax_types":               TaxTypes,
	"tax_codes":               TaxCodes,
	"tax_regions":             TaxRegions,
	"tax_exemption_codes":     TaxExemptionCodes,
	"withholding_tax_types":   WithholdingTaxTypes,
	"audit_file_versions":     AuditFileVersions,
}

// List returns a copy of the named code table, or false if unknown.
func List(name string) ([]Code, bool) {
	src, ok := allLists[name]
	if !ok {
		return nil, false
	}
	out := make([]Code, len(src))
	copy(out, src)
	return out, true
}

// ListNames returns the sorted names accepted by List.
func ListNames() []string {
	names := make([]string, 0, len(allLists))
	for k := range allLists {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
