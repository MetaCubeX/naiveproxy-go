// Test-only entry points for path building, chain validation and tree proofs.
#include "pki/trust_store_in_memory.h"
#include "pki/trust_store_collection.h"
#include "pki/cert_issuer_source_static.h"
#include "pki/path_builder.h"
#include "pki/merkle_tree.h"
#include <string_view>
#include <unordered_map>

static void tree(Input data) {
  MerkleTreeInMemory t;
  for (uint8_t i = 0; i < data[0]; i++) t.Append(Span<const uint8_t>(&i,1));
  Subtree s{data[1], data[2]};
  num(s.IsValid()); num(s.Split()); num(s.Left().Size()); num(s.Right().Size());
  if (!s.IsValid() || s.end > t.Size()) return;
  dump(t.SubtreeHash(s));
  for (uint64_t i = s.start; i < s.end; i++) {
    auto p = t.SubtreeInclusionProof(i, s);
    dump(p);
    auto h = t.GetNode(0,i);
    auto root = EvaluateMerkleSubtreeInclusionProof(p,i,h,s);
    num(bool(root));
    if (root) dump(*root);
    p.push_back(1);
    num(bool(EvaluateMerkleSubtreeInclusionProof(p,i,h,s)));
  }
  std::vector<uint8_t> id = {1,2,3};
  auto a = std::make_shared<MTCAnchor>(id, SignatureAlgorithm::kEcdsaSha256, nullptr,
      std::vector<LogTrustedSubtrees>{{1, {{s, t.SubtreeHash(s)}}}});
  TrustStoreInMemory store;
  num(a->IsValid()); dump(a->TrustedSubtreesDebugString());
  num(store.AddMTCTrustAnchor(a)); num(store.AddMTCTrustAnchor(a)); num(store.ContainsMTCAnchor(a.get()));
  dump(a->AsCert()->der_cert()); dump(a->NormalizedSubject()); dump(*a->SubtreeHash(1,s));
}
static void dump_status(const VerifyError &v) {
  num(int(v.Code())); num(v.Index()); dump(v.DiagnosticString());
}
static void policy_set(const std::set<Input>& policies) {
  num(policies.size());
  for (auto& p : policies) dump(p);
}
// Chromium's libc++ appends equivalent keys. A host STL may instead insert
// before or after the first equivalent key, depending on key type and table
// size. Replay each source's actual insertions to learn its equal_range order.
// Only permute registrations within a normalized subject. The PKI library
// still performs every lookup, trust decision and path comparison.
static std::vector<size_t> registration_order(
    const ParsedCertificateList &certs, std::vector<size_t> indices,
    bool trust_store) {
  std::unordered_multimap<std::string_view, size_t> positions;
  std::unordered_map<std::string_view, std::vector<size_t>> subjects;
  for (size_t i = 0; i < indices.size(); ++i) {
    auto key = BytesAsStringView(certs[indices[i]]->normalized_subject());
    if (trust_store) {
      positions.emplace(key, i);
    } else {
      positions.insert(std::make_pair(key, i));
    }
    subjects[key].push_back(indices[i]);
  }
  for (const auto &[key, entries] : subjects) {
    auto it = positions.equal_range(key).first;
    for (size_t index : entries) {
      indices[it->second] = index;
      ++it;
    }
  }
  return indices;
}

static void chain(char kind, Input data) {
  CertificateTrust trust;
  trust.type = CertificateTrustType(data[0]);
  trust.enforce_anchor_expiry = (data[1]&1)!=0;
  trust.enforce_anchor_constraints = (data[1]&2)!=0;
  trust.require_anchor_basic_constraints = (data[1]&4)!=0;
  trust.require_leaf_selfsigned = (data[1]&8)!=0;
  dump(trust.ToDebugString());
  dump(CertificateTrust::FromDebugString(trust.ToDebugString())->ToDebugString());
  auto purpose = KeyPurpose(data[2]);
  auto explicit_policy = InitialExplicitPolicy(data[3]&1);
  auto inhibit_mapping = InitialPolicyMappingInhibit((data[3]>>1)&1);
  auto inhibit_any = InitialAnyPolicyInhibit((data[3]>>2)&1);
  std::set<Input> initial;
  const uint8_t a[] = {42,3}, b[] = {42,4}, any[] = {85,29,32,0};
  if (data[4]&1) initial.insert(Input(a));
  if (data[4]&2) initial.insert(Input(b));
  if (data[4]&4) initial.insert(Input(any));
  der::GeneralizedTime time{uint16_t(2000 + data[5]), 1, 1, 0, 0, 0};
  SimplePathBuilderDelegate d(2048, SimplePathBuilderDelegate::DigestPolicy::kStrong);
  ParsedCertificateList certs;
  TrustStoreInMemory store;
  CertIssuerSourceStatic issuers;
  std::vector<uint8_t> roles;
  size_t pos = 9;
  while (pos < data.size()) {
    roles.push_back(data[pos++]);
    size_t n = data[pos]*256 + data[pos+1]; pos+=2;
    auto buf = UniquePtr<CRYPTO_BUFFER>(CRYPTO_BUFFER_new(data.data()+pos,n,nullptr));
    pos+=n;
    auto cert = ParsedCertificate::Create(std::move(buf), ParseCertificateOptions{}, nullptr);
    if (!cert) abort();
    certs.push_back(cert);
  }
  std::vector<size_t> trusted, intermediates;
  for (size_t i = 0; i < certs.size(); ++i) {
    if (roles[i] >= 1 && roles[i] <= 3) trusted.push_back(i);
    if (roles[i] == 4 || roles[i] == 5) intermediates.push_back(i);
    if (roles[i] == 5) intermediates.push_back(i);
  }
  for (size_t i : registration_order(certs, std::move(trusted), true)) {
    if (roles[i] == 1) store.AddCertificate(certs[i], trust);
    if (roles[i] == 2) store.AddCertificateWithUnspecifiedTrust(certs[i]);
    if (roles[i] == 3) store.AddDistrustedCertificateForTest(certs[i]);
  }
  for (size_t i : registration_order(certs, std::move(intermediates), false)) {
    issuers.AddCert(certs[i]);
  }
  if (kind=='T') {
    TrustStoreCollection stores;
    TrustStoreInMemory other;
    stores.AddTrustStore(&store); stores.AddTrustStore(&other);
    other.AddTrustAnchorWithConstraints(certs.front());
    for (auto& c : certs) {
      num(store.Contains(c.get()));
      dump(stores.GetTrust(c.get()).ToDebugString());
      ParsedCertificateList found;
      stores.SyncGetIssuersOf(c.get(), &found);
      issuers.SyncGetIssuersOf(c.get(), &found);
      num(found.size());
      for (auto& issuer : found) dump(issuer->tbs().serial_number);
    }
    store.AddDistrustedCertificateBySPKI(std::string(reinterpret_cast<const char*>(certs.front()->tbs().spki_tlv.data()), certs.front()->tbs().spki_tlv.size()));
    store.Clear(); num(store.IsEmpty());
    dump(stores.GetTrust(certs.front().get()).ToDebugString());
    return;
  }
  if (kind=='X') {
    CertPathErrors errors;
    std::set<Input> policies{Input(b)};
    VerifyCertificateChain(certs, TrustAnchor(trust), &d, time, purpose,
        explicit_policy, initial, inhibit_mapping, inhibit_any, &policies, &errors);
    num(errors.ContainsHighSeverityErrors()); dump(errors.ToDebugString(certs));
    policy_set(policies);
    return;
  }
  CertPathBuilder builder(certs.front(), &store, &d, time, purpose, explicit_policy,
                          initial, inhibit_mapping, inhibit_any);
  builder.AddCertIssuerSource(&issuers);
  builder.SetIterationLimit(data[6]); builder.SetDepthLimit(data[7]);
  builder.SetValidPathLimit(data[8]);
  auto result = builder.Run();
  num(result.HasValidPath()); dump_status(result.GetBestPathVerifyError());
  num(result.best_result_index); num(result.iteration_count); num(result.max_depth_seen);
  num(result.exceeded_iteration_limit); num(result.exceeded_deadline);
  num(result.paths.size());
  for (auto& path:result.paths) {
    num(path->IsValid()); dump_status(path->GetVerifyError());
    dump(path->last_cert_trust.ToDebugString());
    num(path->certs.size());
    for (auto& cert:path->certs) dump(cert->tbs().serial_number);
    dump(path->errors.ToDebugString(path->certs)); policy_set(path->user_constrained_policy_set);
  }
}
