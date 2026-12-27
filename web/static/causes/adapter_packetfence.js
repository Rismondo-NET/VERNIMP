(() => {
  'use strict';
  const { register, plain } = window.Vernimp.causes;
  register({
    packetfence_certificate_key_type: plain('key', 'PacketFence needs a certificate with an RSA key', 'Choose RSA 3072 or RSA 4096 as the key type of this certificate, then order it again.'),
  });
})();
