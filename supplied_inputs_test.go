package c_polygonid

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"

	httpmock "github.com/0xPolygonID/c-polygonid/testing"
	"github.com/stretchr/testify/require"
)

const (
	suppliedTestKycV3URL = "https://raw.githubusercontent.com/iden3/" +
		"claim-schema-vocab/main/schemas/json-ld/kyc-v3.json-ld"
	suppliedTestCredV2URL = "https://raw.githubusercontent.com/iden3/" +
		"claim-schema-vocab/main/schemas/json-ld/iden3credential-v2.json-ld"
	suppliedTestKycV3InnerURL = "https://example.org/supplied-test/" +
		"kyc-v3-inner.json-ld"
	suppliedTestStatusURL = "http://localhost:8001/api/v1/identities/" +
		"did%3Aiden3%3Apolygon%3Amumbai%3AwuQT8NtFq736wsJahUuZpbA8otTzjKGyKj4i4yWtU" +
		"/claims/revocation/status/"
)

func suppliedTestFile(t testing.TB, name string) json.RawMessage {
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return b
}

func suppliedTestStatus(t testing.TB, nonce uint64,
	file string) map[string]any {

	return map[string]any{
		"credentialStatus": map[string]any{
			"id":              suppliedTestStatusURL + strconv.FormatUint(nonce, 10),
			"type":            "SparseMerkleTreeProof",
			"revocationNonce": nonce,
		},
		"revocationStatus": suppliedTestFile(t, file),
	}
}

func suppliedTestDocuments(t testing.TB) map[string]json.RawMessage {
	return map[string]json.RawMessage{
		suppliedTestKycV3URL:  suppliedTestFile(t, "httpresp_kyc-v3.json-ld"),
		suppliedTestCredV2URL: suppliedTestFile(t, "httpresp_iden3credential_v2.json"),
	}
}

// suppliedTestRequest is the inputs request in [file] with [extra] added
// at its top level.
func suppliedTestRequest(t testing.TB, file string,
	extra map[string]any) []byte {

	var obj map[string]any
	require.NoError(t, json.Unmarshal(readFixtureFile(file), &obj))
	for k, v := range extra {
		obj[k] = v
	}
	b, err := json.Marshal(obj)
	require.NoError(t, err)
	return b
}

func suppliedTestStatuses(t testing.TB) []any {
	return []any{
		suppliedTestStatus(t, 2376431481,
			"httpresp_rev_status_2376431481.json"),
		suppliedTestStatus(t, 0,
			"httpresp_rev_status_wuQT8NtFq736wsJahUuZpbA8otTzjKGyKj4i4yWtU_0.json"),
	}
}

func TestSuppliedInputs(t *testing.T) {
	mockBadgerLog(t)
	ctx := context.Background()

	run := func(t testing.TB, fn func(context.Context, EnvConfig, []byte) (
		AtomicQueryInputsResponse, error), in []byte) (
		AtomicQueryInputsResponse, error) {

		require.NoError(t, CleanCache(""))
		return fn(ctx, EnvConfig{}, in)
	}

	t.Run("V3 Sig offline: the same inputs, and no HTTP request",
		func(t *testing.T) {
			// No routes: any HTTP request fails the test.
			defer httpmock.MockHTTPClient(t, map[string]string{})()

			out, err := run(t, AtomicQueryV3InputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
					map[string]any{
						"revocationStatuses": suppliedTestStatuses(t),
						"documents":          suppliedTestDocuments(t),
						"offline":            true,
					}))
			require.NoError(t, err)
			assertEqualWithoutTimestamp(t, "atomic_query_v3_sig_output.json",
				out.Inputs)
		})

	t.Run("V3 MTP offline: the same inputs, and no HTTP request",
		func(t *testing.T) {
			defer httpmock.MockHTTPClient(t, map[string]string{})()

			out, err := run(t, AtomicQueryV3InputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_mtp_inputs.json",
					map[string]any{
						"revocationStatuses": suppliedTestStatuses(t)[:1],
						"documents":          suppliedTestDocuments(t),
						"offline":            true,
					}))
			require.NoError(t, err)
			assertEqualWithoutTimestamp(t, "atomic_query_v3_mtp_output.json",
				out.Inputs)
		})

	t.Run("V3 stable offline: the same inputs and target circuit",
		func(t *testing.T) {
			defer httpmock.MockHTTPClient(t, map[string]string{})()

			out, err := run(t, GenericInputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_stable_mtp_inputs.json",
					map[string]any{
						"revocationStatuses": suppliedTestStatuses(t)[:1],
						"documents":          suppliedTestDocuments(t),
						"offline":            true,
					}))
			require.NoError(t, err)
			assertEqualWithoutTimestamp(t,
				"atomic_query_v3_stable_mtp_output.json", out.Inputs)
			require.Equal(t, "credentialAtomicQueryV3-16-16-64",
				string(out.CircuitID))
		})

	t.Run("offline, the credential's status not supplied: a user status "+
		"error, and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		_, err := run(t, AtomicQueryV3InputsFromJson,
			suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
				map[string]any{
					"revocationStatuses": suppliedTestStatuses(t)[1:],
					"documents":          suppliedTestDocuments(t),
					"offline":            true,
				}))
		var statusErr ErrCredentialStatus
		require.True(t, errors.As(err, &statusErr), "%v", err)
		require.Equal(t, CredentialStatusOwnerUser, statusErr.Owner())
		require.ErrorIs(t, err, errNotSuppliedOffline)
	})

	t.Run("offline, the issuer key's status not supplied: an issuer "+
		"status error, and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		_, err := run(t, AtomicQueryV3InputsFromJson,
			suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
				map[string]any{
					"revocationStatuses": suppliedTestStatuses(t)[:1],
					"documents":          suppliedTestDocuments(t),
					"offline":            true,
				}))
		var statusErr ErrCredentialStatus
		require.True(t, errors.As(err, &statusErr), "%v", err)
		require.Equal(t, CredentialStatusOwnerIssuer, statusErr.Owner())
		require.ErrorIs(t, err, errNotSuppliedOffline)
	})

	t.Run("offline, a document not supplied: an error, and no HTTP request",
		func(t *testing.T) {
			defer httpmock.MockHTTPClient(t, map[string]string{})()

			docs := suppliedTestDocuments(t)
			delete(docs, suppliedTestKycV3URL)
			_, err := run(t, AtomicQueryV3InputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
					map[string]any{
						"revocationStatuses": suppliedTestStatuses(t),
						"documents":          docs,
						"offline":            true,
					}))
			require.ErrorContains(t, err,
				"is not supplied and the request is offline")
		})

	for name, change := range map[string][2]any{
		"a nonce off by one": {"revocationNonce", 2376431482},
		"another type":       {"type", "Iden3ReverseSparseMerkleTreeProof"},
		"another id":         {"id", suppliedTestStatusURL + "1"},
	} {
		t.Run("a supplied status must match id, type and nonce: "+name+
			" is resolved as before", func(t *testing.T) {
			defer httpmock.MockHTTPClient(t, map[string]string{
				suppliedTestStatusURL + "2376431481": "testdata/httpresp_rev_status_2376431481.json",
			})()

			wrong := suppliedTestStatus(t, 2376431481,
				"httpresp_rev_status_2376431481.json")
			wrong["credentialStatus"].(map[string]any)[change[0].(string)] =
				change[1]
			out, err := run(t, AtomicQueryV3InputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
					map[string]any{
						"revocationStatuses": []any{wrong,
							suppliedTestStatuses(t)[1]},
						"documents": suppliedTestDocuments(t),
					}))
			require.NoError(t, err)
			assertEqualWithoutTimestamp(t,
				"atomic_query_v3_sig_output.json", out.Inputs)
		})
	}

	t.Run("online with statuses supplied: only the documents are fetched",
		func(t *testing.T) {
			defer httpmock.MockHTTPClient(t, map[string]string{
				suppliedTestKycV3URL:  "testdata/httpresp_kyc-v3.json-ld",
				suppliedTestCredV2URL: "testdata/httpresp_iden3credential_v2.json",
			})()

			out, err := run(t, AtomicQueryV3InputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
					map[string]any{
						"revocationStatuses": suppliedTestStatuses(t),
					}))
			require.NoError(t, err)
			assertEqualWithoutTimestamp(t, "atomic_query_v3_sig_output.json",
				out.Inputs)
		})

	t.Run("a supplied status is validated as a resolved one: the issuer "+
		"key's status with a state that is not its roots' is refused",
		func(t *testing.T) {
			defer httpmock.MockHTTPClient(t, map[string]string{})()

			forged := suppliedTestStatuses(t)[1].(map[string]any)
			var status map[string]any
			require.NoError(t, json.Unmarshal(
				forged["revocationStatus"].(json.RawMessage), &status))
			issuer := status["issuer"].(map[string]any)
			issuer["state"] = issuer["claimsTreeRoot"]
			forged["revocationStatus"] = status
			_, err := run(t, AtomicQueryV3InputsFromJson,
				suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
					map[string]any{
						"revocationStatuses": []any{
							suppliedTestStatuses(t)[0], forged},
						"documents": suppliedTestDocuments(t),
						"offline":   true,
					}))
			var statusErr ErrCredentialStatus
			require.True(t, errors.As(err, &statusErr), "%v", err)
			require.Equal(t, CredentialStatusOwnerIssuer, statusErr.Owner())
			var treeErr ErrCredentialStatusTreeState
			require.True(t, errors.As(err, &treeErr), "%v", err)
		})

	// A supplied context that refers to another context: that one is
	// loaded through the supplied documents too, on every path (the
	// credential, the query's field path, its datatype).
	nestedDocuments := func(t testing.TB, inner bool) map[string]json.RawMessage {
		docs := suppliedTestDocuments(t)
		docs[suppliedTestKycV3URL] = json.RawMessage(
			`{"@context": ["` + suppliedTestKycV3InnerURL + `"]}`)
		if inner {
			docs[suppliedTestKycV3InnerURL] = suppliedTestFile(t,
				"httpresp_kyc-v3.json-ld")
		}
		return docs
	}

	t.Run("offline, a supplied context referring to another supplied one: "+
		"the same inputs, and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		out, err := run(t, AtomicQueryV3InputsFromJson,
			suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
				map[string]any{
					"revocationStatuses": suppliedTestStatuses(t),
					"documents":          nestedDocuments(t, true),
					"offline":            true,
				}))
		require.NoError(t, err)
		assertEqualWithoutTimestamp(t, "atomic_query_v3_sig_output.json",
			out.Inputs)
	})

	t.Run("offline, a supplied context referring to one not supplied: an "+
		"error, and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		_, err := run(t, AtomicQueryV3InputsFromJson,
			suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
				map[string]any{
					"revocationStatuses": suppliedTestStatuses(t),
					"documents":          nestedDocuments(t, false),
					"offline":            true,
				}))
		require.ErrorContains(t, err,
			"is not supplied and the request is offline")
	})

	t.Run("a supplied W3C credentials v1 context does not replace the "+
		"embedded one", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		docs := suppliedTestDocuments(t)
		docs[credentialsV1URL] = json.RawMessage(
			`{"@context": {"@vocab": "https://example.org/other#"}}`)
		out, err := run(t, AtomicQueryV3InputsFromJson,
			suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
				map[string]any{
					"revocationStatuses": suppliedTestStatuses(t),
					"documents":          docs,
					"offline":            true,
				}))
		require.NoError(t, err)
		assertEqualWithoutTimestamp(t, "atomic_query_v3_sig_output.json",
			out.Inputs)
	})

	t.Run("a supplied status needs its id and type", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		bad := suppliedTestStatuses(t)[0].(map[string]any)
		delete(bad["credentialStatus"].(map[string]any), "type")
		_, err := run(t, AtomicQueryV3InputsFromJson,
			suppliedTestRequest(t, "atomic_query_v3_sig_inputs.json",
				map[string]any{
					"revocationStatuses": []any{bad},
					"offline":            true,
				}))
		require.ErrorContains(t, err, "credential status id and type are required")
	})
}

// The other functions that read the supplied fields:
// CredentialStatusCheck, W3CCredentialToCoreClaim and PreCacheVC.
func TestSuppliedInputsOtherFunctions(t *testing.T) {
	mockBadgerLog(t)
	ctx := context.Background()

	with := func(t testing.TB, in []byte, extra map[string]any) []byte {
		var obj map[string]any
		require.NoError(t, json.Unmarshal(in, &obj))
		for k, v := range extra {
			obj[k] = v
		}
		b, err := json.Marshal(obj)
		require.NoError(t, err)
		return b
	}

	t.Run("CredentialStatusCheck offline, the status supplied: valid, "+
		"and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		resp, err := CredentialStatusCheck(ctx, EnvConfig{},
			with(t, readJsonFile(t, "credential_status_request.json"),
				map[string]any{
					"revocationStatuses": suppliedTestStatuses(t)[1:],
					"offline":            true,
				}))
		require.NoError(t, err)
		require.True(t, resp.Valid)
	})

	t.Run("CredentialStatusCheck offline, the status not supplied: an "+
		"error, and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		_, err := CredentialStatusCheck(ctx, EnvConfig{},
			with(t, readJsonFile(t, "credential_status_request.json"),
				map[string]any{"offline": true}))
		require.ErrorIs(t, err, errNotSuppliedOffline)
	})

	coreClaimRequest := func(t testing.TB) []byte {
		var obj struct {
			VerifiableCredentials json.RawMessage `json:"verifiableCredentials"`
		}
		require.NoError(t, json.Unmarshal(
			readFixtureFile("atomic_query_v3_sig_inputs.json"), &obj))
		b, err := json.Marshal(map[string]any{
			"w3cCredential": obj.VerifiableCredentials,
		})
		require.NoError(t, err)
		return b
	}

	t.Run("W3CCredentialToCoreClaim offline with the documents: the "+
		"claim it builds online, and no HTTP request", func(t *testing.T) {
		online := func() CoreClaimResponse {
			defer httpmock.MockHTTPClient(t, map[string]string{
				suppliedTestKycV3URL:  "testdata/httpresp_kyc-v3.json-ld",
				suppliedTestCredV2URL: "testdata/httpresp_iden3credential_v2.json",
			}, httpmock.IgnoreUntouchedURLs())()
			resp, err := W3CCredentialToCoreClaim(ctx,
				cfgWithCacheDir(t, EnvConfig{}), coreClaimRequest(t))
			require.NoError(t, err)
			return resp
		}()

		defer httpmock.MockHTTPClient(t, map[string]string{})()
		resp, err := W3CCredentialToCoreClaim(ctx,
			cfgWithCacheDir(t, EnvConfig{}),
			with(t, coreClaimRequest(t), map[string]any{
				"documents": suppliedTestDocuments(t),
				"offline":   true,
			}))
		require.NoError(t, err)
		require.Equal(t, online, resp)
	})

	t.Run("W3CCredentialToCoreClaim offline, a document not supplied: an "+
		"error, and no HTTP request", func(t *testing.T) {
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		docs := suppliedTestDocuments(t)
		delete(docs, suppliedTestKycV3URL)
		_, err := W3CCredentialToCoreClaim(ctx,
			cfgWithCacheDir(t, EnvConfig{}),
			with(t, coreClaimRequest(t), map[string]any{
				"documents": docs,
				"offline":   true,
			}))
		require.ErrorContains(t, err,
			"is not supplied and the request is offline")
	})

	t.Run("PreCacheVC offline with the documents: the same merklized "+
		"root, and no HTTP request", func(t *testing.T) {
		flushCacheDB(t)
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		in := readFixtureFile("atomic_query_mtp_v2_inputs.json")
		cfg := EnvConfig{}
		err := PreCacheVC(ctx, cfg, with(t, in, map[string]any{
			"documents": suppliedTestDocuments(t),
			"offline":   true,
		}))
		require.NoError(t, err)

		db := getTestCacheDB(t)
		mz, _, err := getMzCache(ctx, db, vcCredChecksum(in),
			cfg.documentLoader())
		require.NoError(t, err)
		require.Equal(t,
			"3785566424189219886048259268949130722637888661451289758794190101230031697297",
			mz.Root().BigInt().String())
		require.NoError(t, db.DropAll())
	})

	t.Run("PreCacheVC offline, a document not supplied: an error, and no "+
		"HTTP request", func(t *testing.T) {
		flushCacheDB(t)
		defer httpmock.MockHTTPClient(t, map[string]string{})()

		docs := suppliedTestDocuments(t)
		delete(docs, suppliedTestCredV2URL)
		err := PreCacheVC(ctx, EnvConfig{}, with(t,
			readFixtureFile("atomic_query_mtp_v2_inputs.json"),
			map[string]any{"documents": docs, "offline": true}))
		require.ErrorContains(t, err,
			"is not supplied and the request is offline")
	})
}
