package cause

const PacketFenceKeyType = "packetfence_certificate_key_type"

func init() {
	registerFixedSentences(map[string]string{
		PacketFenceKeyType: "PacketFence requires an RSA key. Choose RSA 3072 or RSA 4096.",
	})
}
