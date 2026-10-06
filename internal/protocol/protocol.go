package protocol

// SignRequest is the only request understood by the local signer.  The
// private CA key is intentionally not part of this protocol.
type SignRequest struct {
	PublicKey string `json:"public_key"`
	Principal string `json:"principal"`
	KeyID     string `json:"key_id"`
	TTL       int64  `json:"ttl_seconds"`
}

type SignResponse struct {
	Certificate string `json:"certificate,omitempty"`
	Serial      uint64 `json:"serial,omitempty"`
	ValidBefore uint64 `json:"valid_before,omitempty"`
	Error       string `json:"error,omitempty"`
}
