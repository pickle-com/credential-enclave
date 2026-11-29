// What every verification starts from. The assembly puts the values of protocol/trust/ of the
// same commit into the line below: the AWS Nitro Enclaves root certificates (nitro_roots), the
// certificate authorities of Sigstore (certificate_authorities: root and intermediate), the public
// keys of the transparency logs (transparency_logs), the public repository (repository: address,
// id, owner_id) and the operator signing keys (operator_keys: key, public). Certificates are the
// base64url of their DER, public keys the base64url of their uncompressed point.
/* @trust */

// The log store of each env: the value that names the buckets, the AWS region, the AWS account
// that owns the buckets and the number of buckets. A node receives the user key only when the log
// store of its binding equals the value of the env of the device.
const LOG_STORES = {
  prod: { name: "character-credential-log-prod", region: "us-west-2", account: "553424001018", buckets: 1024 },
  dev: { name: "character-credential-log-dev", region: "us-west-2", account: "553424001018", buckets: 32 },
  alpha: { name: "character-credential-log-alpha", region: "us-west-2", account: "553424001018", buckets: 32 },
};
