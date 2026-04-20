const crypto = require('crypto');

module.exports = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-License-Key');

  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  try {
    const { keyType = 'rsa', format = 'pem', keySize = 2048 } = req.body || {};
    const licenseKey = req.headers['x-license-key'];

    // Validate license if provided (optional for demo, required for API)
    const isLicensed = licenseKey && licenseKey.startsWith('keyforge_');

    let result = {};

    switch (keyType.toLowerCase()) {
      case 'rsa':
        result = generateRSAKeys(keySize, format);
        break;
      case 'ecdsa':
      case 'ec':
        result = generateECDSAKeys(format);
        break;
      case 'eddsa':
      case 'ed25519':
        result = generateEdDSAKeys(format);
        break;
      default:
        return res.status(400).json({ error: 'Unsupported key type. Use: rsa, ecdsa, eddsa' });
    }

    // Add JWKS format if requested
    if (format === 'jwks') {
      result.jwks = generateJWKS(result.publicKey, keyType);
    }

    return res.status(200).json({
      success: true,
      keyType,
      format,
      licensed: isLicensed,
      ...result
    });

  } catch (error) {
    console.error('Key generation error:', error);
    return res.status(500).json({
      error: 'Key generation failed',
      message: error.message
    });
  }
};

function generateRSAKeys(keySize, format) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: keySize,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

  if (format === 'pem') {
    return { publicKey, privateKey };
  }

  // For JWKS, we need to extract components
  const publicKeyObj = crypto.createPublicKey(publicKey);
  const privateKeyObj = crypto.createPrivateKey(privateKey);

  return {
    publicKey: publicKeyObj.export({ type: 'spki', format: 'jwk' }),
    privateKey: privateKeyObj.export({ type: 'pkcs8', format: 'jwk' })
  };
}

function generateECDSAKeys(format) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

  if (format === 'pem') {
    return { publicKey, privateKey };
  }

  const publicKeyObj = crypto.createPublicKey(publicKey);
  const privateKeyObj = crypto.createPrivateKey(privateKey);

  return {
    publicKey: publicKeyObj.export({ type: 'spki', format: 'jwk' }),
    privateKey: privateKeyObj.export({ type: 'pkcs8', format: 'jwk' })
  };
}

function generateEdDSAKeys(format) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

  if (format === 'pem') {
    return { publicKey, privateKey };
  }

  const publicKeyObj = crypto.createPublicKey(publicKey);
  const privateKeyObj = crypto.createPrivateKey(privateKey);

  return {
    publicKey: publicKeyObj.export({ type: 'spki', format: 'jwk' }),
    privateKey: privateKeyObj.export({ type: 'pkcs8', format: 'jwk' })
  };
}

function generateJWKS(publicKey, keyType) {
  const kid = `key-${Date.now().toString(36)}-${Math.random().toString(36).substr(2, 9)}`;
  const alg = keyType === 'rsa' ? 'RS256' : (keyType === 'ecdsa' ? 'ES256' : 'EdDSA');

  return {
    keys: [{
      kty: keyType === 'rsa' ? 'RSA' : (keyType === 'ecdsa' ? 'EC' : 'OKP'),
      kid,
      use: 'sig',
      alg,
      ...(typeof publicKey === 'object' ? publicKey : {})
    }]
  };
}
