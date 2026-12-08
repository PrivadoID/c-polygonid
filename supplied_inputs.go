package c_polygonid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/iden3/go-schema-processor/v2/verifiable"
	"github.com/piprate/json-gold/ld"
)

// Requests may carry what the library would otherwise fetch, for callers
// that resolve revocation status and load JSON-LD documents themselves (an
// offline wallet, say). These functions read the fields below:
//
//   - the atomic query inputs: AtomicQueryMtpV2InputsFromJson,
//     AtomicQuerySigV2InputsFromJson, their OnChain variants,
//     AtomicQueryV3InputsFromJson, AtomicQueryV3OnChainInputsFromJson,
//     LinkedMultiQueryInputsFromJson, and GenericInputsFromJson for the
//     circuits it routes to them;
//   - CredentialStatusCheck (the revocation statuses and the offline flag);
//   - W3CCredentialToCoreClaim and PreCacheVC (the documents and the
//     offline flag).
//
// Every other function ignores them:
//
//
//	{
//	  ...,
//	  "revocationStatuses": [
//	    {
//	      "credentialStatus": {"id": "...", "type": "...", "revocationNonce": 1},
//	      "revocationStatus": {"issuer": {...}, "mtp": {...}}
//	    }
//	  ],
//	  "documents": {"https://example.com/schema.jsonld": {...}},
//	  "offline": true
//	}
//
// A supplied revocation status is used for the credential status (of the
// credential, or of the issuer's auth claim in a BJJ signature proof) whose
// id, type and revocation nonce match it exactly, in place of resolving it.
// It is validated as a resolved one is. It is not written to the cache.
//
// A supplied revocation status is checked only for its own consistency:
// its state is the hash of its roots, and the nonce is not in its
// revocation tree. That the state is the issuer's published one is the
// caller's to check; the resolvers get it from the chain or the reverse
// hash service.
//
// A supplied document is returned for its exact URL in place of loading
// it, on every path that loads one (the credential, the query's field path
// and its datatype, the contexts they refer to). The W3C credentials v1
// context is always the embedded copy.
//
// With "offline" set, nothing is fetched: a credential status with no
// supplied revocation status fails with ErrCredentialStatusResolve, and a
// document that is not supplied (other than the embedded W3C credentials
// v1 context) fails to load. The document cache is not read either.
//
// Without these fields, nothing changes.

type suppliedRevocationStatus struct {
	CredentialStatus verifiable.CredentialStatus `json:"credentialStatus"`
	RevocationStatus verifiable.RevocationStatus `json:"revocationStatus"`
}

type suppliedInputs struct {
	RevocationStatuses []suppliedRevocationStatus `json:"revocationStatuses"`
	Documents          map[string]json.RawMessage `json:"documents"`
	Offline            bool                       `json:"offline"`
}

var errNotSuppliedOffline = errors.New(
	"revocation status is not supplied and the request is offline")

// withSuppliedInputs returns cfg with the revocation statuses, documents
// and offline flag that the inputs request [in] carries, if any.
func (cfg EnvConfig) withSuppliedInputs(in []byte) (EnvConfig, error) {
	var s suppliedInputs
	err := json.Unmarshal(in, &s)
	if err != nil {
		return cfg, err
	}

	if len(s.RevocationStatuses) == 0 && len(s.Documents) == 0 &&
		!s.Offline {
		return cfg, nil
	}

	for i, st := range s.RevocationStatuses {
		if st.CredentialStatus.ID == "" || st.CredentialStatus.Type == "" {
			return cfg, fmt.Errorf(
				"supplied revocation status %v: credential status id and "+
					"type are required", i)
		}
	}

	docs := make(map[string]any, len(s.Documents))
	for u, raw := range s.Documents {
		doc, err := ld.DocumentFromReader(bytes.NewReader(raw))
		if err != nil {
			return cfg, fmt.Errorf("supplied document %v: %w", u, err)
		}
		docs[u] = doc
	}

	cfg.suppliedRevocationStatuses = s.RevocationStatuses
	cfg.suppliedDocuments = docs
	cfg.offline = s.Offline
	return cfg, nil
}

// suppliedRevocationStatus returns the supplied revocation status for
// credStatus: the one whose id, type and revocation nonce match it.
func (cfg EnvConfig) suppliedRevocationStatus(
	credStatus verifiable.CredentialStatus) (
	verifiable.RevocationStatus, bool) {

	for _, st := range cfg.suppliedRevocationStatuses {
		if st.CredentialStatus.ID == credStatus.ID &&
			st.CredentialStatus.Type == credStatus.Type &&
			st.CredentialStatus.RevocationNonce == credStatus.RevocationNonce {

			return st.RevocationStatus, true
		}
	}
	return verifiable.RevocationStatus{}, false
}

// suppliedDocumentLoader returns the embedded W3C credentials v1 context
// for its URL (a supplied document never replaces it), then the supplied
// documents, then (online) whatever next loads, or (offline) nothing.
type suppliedDocumentLoader struct {
	documents map[string]any
	offline   bool
	next      ld.DocumentLoader
}

func (l suppliedDocumentLoader) LoadDocument(
	u string) (*ld.RemoteDocument, error) {

	if u == credentialsV1URL {
		doc, err := ld.DocumentFromReader(
			bytes.NewReader(credentialsV1JsonLDBytes))
		if err != nil {
			return nil, err
		}
		return &ld.RemoteDocument{DocumentURL: u, Document: doc}, nil
	}
	if doc, ok := l.documents[u]; ok {
		return &ld.RemoteDocument{DocumentURL: u, Document: doc}, nil
	}
	if !l.offline {
		return l.next.LoadDocument(u)
	}
	return nil, ld.NewJsonLdError(ld.LoadingDocumentFailed,
		fmt.Sprintf("document %v is not supplied and the request is offline",
			u))
}

const credentialsV1URL = "https://www.w3.org/2018/credentials/v1"
