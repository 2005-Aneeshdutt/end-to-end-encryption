function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  if (base64 === null || base64 === undefined) {
    throw new Error('Invalid base64 string: null or undefined');
  }
  if (typeof base64 !== 'string') {
    throw new Error('Invalid base64 string: expected string, got ' + typeof base64);
  }
  if (base64.length === 0) {
    throw new Error('Invalid base64 string: empty string');
  }
  
  try {
    const cleaned = base64.trim().replace(/\s/g, '');
    if (cleaned.length === 0) {
      throw new Error('Invalid base64 string: empty after cleaning');
    }
    const binary = atob(cleaned);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  } catch (error) {
    throw new Error('Failed to decode base64: ' + error.message + ' (input: ' + (base64 ? base64.substring(0, 50) : 'null') + '...)');
  }
}

async function generateKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: 'P-256'
    },
    true,
    ['deriveKey', 'deriveBits']
  );

  const publicKeyBuffer = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const privateKeyBuffer = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);

  return {
    publicKey: arrayBufferToBase64(publicKeyBuffer),
    privateKey: arrayBufferToBase64(privateKeyBuffer),
    keyPair
  };
}

async function importPublicKey(publicKeyBase64) {
  const keyBuffer = base64ToArrayBuffer(publicKeyBase64);
  return await crypto.subtle.importKey(
    'raw',
    keyBuffer,
    {
      name: 'ECDH',
      namedCurve: 'P-256'
    },
    true,
    []
  );
}

async function importPrivateKey(privateKeyBase64) {
  const keyBuffer = base64ToArrayBuffer(privateKeyBase64);
  return await crypto.subtle.importKey(
    'pkcs8',
    keyBuffer,
    {
      name: 'ECDH',
      namedCurve: 'P-256'
    },
    true,
    ['deriveKey', 'deriveBits']
  );
}

async function deriveSharedSecret(privateKeyBase64, publicKeyBase64) {
  const privateKey = await importPrivateKey(privateKeyBase64);
  const publicKey = await importPublicKey(publicKeyBase64);

  const sharedSecret = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: publicKey
    },
    privateKey,
    256
  );

  return arrayBufferToBase64(sharedSecret);
}

async function hkdf(ikm, salt, info, length) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    base64ToArrayBuffer(ikm),
    'HKDF',
    false,
    ['deriveBits']
  );

  let saltBuffer;
  if (!salt || salt === '' || (typeof salt === 'string' && salt.trim() === '')) {
    saltBuffer = new Uint8Array(32);
  } else if (typeof salt === 'string') {
    saltBuffer = base64ToArrayBuffer(salt);
  } else {
    saltBuffer = salt;
  }

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: saltBuffer,
      info: new TextEncoder().encode(info)
    },
    keyMaterial,
    length * 8
  );

  return arrayBufferToBase64(derivedBits);
}

function generateRandomBytes(length) {
  const array = new Uint8Array(length);
  crypto.getRandomValues(array);
  return arrayBufferToBase64(array.buffer);
}

async function encryptAESGCM(plaintext, keyBase64, ivBase64 = null) {
  const keyBuffer = base64ToArrayBuffer(keyBase64);
  const key = await crypto.subtle.importKey(
    'raw',
    keyBuffer,
    'AES-GCM',
    false,
    ['encrypt']
  );

  const iv = ivBase64 ? base64ToArrayBuffer(ivBase64) : crypto.getRandomValues(new Uint8Array(12));
  const plaintextBuffer = new TextEncoder().encode(plaintext);

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      tagLength: 128
    },
    key,
    plaintextBuffer
  );

  return {
    ciphertext: arrayBufferToBase64(ciphertext),
    iv: arrayBufferToBase64(iv)
  };
}

async function decryptAESGCM(ciphertextBase64, keyBase64, ivBase64) {
  try {
    if (!ciphertextBase64 || !keyBase64 || !ivBase64) {
      throw new Error('Missing required parameters for decryption');
    }

    const keyBuffer = base64ToArrayBuffer(keyBase64);
    const key = await crypto.subtle.importKey(
      'raw',
      keyBuffer,
      'AES-GCM',
      false,
      ['decrypt']
    );

    const ciphertext = base64ToArrayBuffer(ciphertextBase64);
    const iv = base64ToArrayBuffer(ivBase64);

    let plaintext;
    try {
      plaintext = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: iv,
          tagLength: 128
        },
        key,
        ciphertext
      );
    } catch (error) {
      console.error('AES-GCM DECRYPTION FAILED');
      console.error('Error details:', {
        name: error.name,
        message: error.message || 'Unknown error',
        hasCiphertext: !!ciphertextBase64,
        ciphertextLength: ciphertext ? ciphertext.byteLength : 0,
        hasKey: !!keyBase64,
        hasIV: !!ivBase64,
        ivLength: iv ? iv.byteLength : 0
      });
      throw error;
    }

    return new TextDecoder().decode(plaintext);
  } catch (error) {
    if (error.message && error.message.includes('AES-GCM decryption failed')) {
      throw error;
    }
    const errorDetails = {
      name: error.name,
      message: error.message || 'Unknown error',
      hasCiphertext: !!ciphertextBase64,
      hasKey: !!keyBase64,
      hasIV: !!ivBase64
    };
    console.error('AES-GCM decryption error details:', errorDetails);
    throw new Error(`AES-GCM decryption failed: ${error.message || error.name || 'Unknown error'}`);
  }
}

async function signData(data, privateKeyBase64) {
  const keyBuffer = base64ToArrayBuffer(privateKeyBase64);
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    keyBuffer,
    {
      name: 'ECDSA',
      namedCurve: 'P-256'
    },
    false,
    ['sign']
  );

  const dataBuffer = new TextEncoder().encode(data);
  const signature = await crypto.subtle.sign(
    {
      name: 'ECDSA',
      hash: 'SHA-256'
    },
    privateKey,
    dataBuffer
  );

  return arrayBufferToBase64(signature);
}

async function verifySignature(data, signatureBase64, publicKeyBase64) {
  const keyBuffer = base64ToArrayBuffer(publicKeyBase64);
  const publicKey = await crypto.subtle.importKey(
    'raw',
    keyBuffer,
    {
      name: 'ECDSA',
      namedCurve: 'P-256'
    },
    false,
    ['verify']
  );

  const dataBuffer = new TextEncoder().encode(data);
  const signature = base64ToArrayBuffer(signatureBase64);

  return await crypto.subtle.verify(
    {
      name: 'ECDSA',
      hash: 'SHA-256'
    },
    publicKey,
    signature,
    dataBuffer
  );
}

export {
  generateKeyPair,
  importPublicKey,
  importPrivateKey,
  deriveSharedSecret,
  hkdf,
  generateRandomBytes,
  encryptAESGCM,
  decryptAESGCM,
  signData,
  verifySignature,
  arrayBufferToBase64,
  base64ToArrayBuffer
};
