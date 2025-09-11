'use strict';

// Initialize crypto API based on environment
const crypto = (() => {
    if (typeof window === 'undefined') {
        return require('crypto');
    }
    return window.crypto || window.msCrypto;
})();

// AES S-Box lookup table for SubBytes transformation
const S_BOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16
];

// Inverse S-Box lookup table for InvSubBytes transformation
const INV_S_BOX = [
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D
];

// Round constants for key expansion
const R_CON = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A,
    0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91, 0x39
];

// Utility function for runtime assertions
const assert = (condition, message = "Assertion failed") => {
    if (!condition) {
        throw new Error(message);
    }
};

// XOR state with round key
const addRoundKey = (state, roundKey) => {
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            state[i][j] ^= roundKey[i][j];
        }
    }
    return state;
};

// Apply S-Box substitution to each byte in state
const subBytes = (state) => {
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            state[i][j] = S_BOX[state[i][j]];
        }
    }
    return state;
};

// Apply inverse S-Box substitution to each byte in state
const invSubBytes = (state) => {
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            state[i][j] = INV_S_BOX[state[i][j]];
        }
    }
    return state;
};

// Shift rows operation for AES encryption
const shiftRows = (s) => {
    // Row 1: shift left by 1
    [s[0][1], s[1][1], s[2][1], s[3][1]] = [s[1][1], s[2][1], s[3][1], s[0][1]];
    
    // Row 2: shift left by 2
    [s[0][2], s[1][2], s[2][2], s[3][2]] = [s[2][2], s[3][2], s[0][2], s[1][2]];
    
    // Row 3: shift left by 3
    [s[0][3], s[1][3], s[2][3], s[3][3]] = [s[3][3], s[0][3], s[1][3], s[2][3]];
    
    return s;
};

// Inverse shift rows operation for AES decryption
const invShiftRows = (s) => {
    // Row 1: shift right by 1
    [s[0][1], s[1][1], s[2][1], s[3][1]] = [s[3][1], s[0][1], s[1][1], s[2][1]];
    
    // Row 2: shift right by 2
    [s[0][2], s[1][2], s[2][2], s[3][2]] = [s[2][2], s[3][2], s[0][2], s[1][2]];
    
    // Row 3: shift right by 3
    [s[0][3], s[1][3], s[2][3], s[3][3]] = [s[1][3], s[2][3], s[3][3], s[0][3]];
    
    return s;
};

// Multiply by 2 in GF(2^8) with modulo reduction
const xtime = (a) => (((a << 1) ^ ((a & 0x80) ? 0x1B : 0)) & 0xFF);

// Mix single column operation for MixColumns transformation
const mixSingleColumn = (column) => {
    const [a, b, c, d] = column;
    const t = a ^ b ^ c ^ d;
    
    return [
        a ^ t ^ xtime(a ^ b),
        b ^ t ^ xtime(b ^ c),
        c ^ t ^ xtime(c ^ d),
        d ^ t ^ xtime(d ^ a)
    ];
};

// Apply MixColumns transformation to state
const mixColumns = (state) => {
    for (let i = 0; i < 4; i++) {
        state[i] = mixSingleColumn(state[i]);
    }
    return state;
};

// Apply inverse MixColumns transformation to state
const invMixColumns = (state) => {
    for (let i = 0; i < 4; i++) {
        const u = xtime(xtime(state[i][0] ^ state[i][2]));
        const v = xtime(xtime(state[i][1] ^ state[i][3]));
        state[i][0] ^= u;
        state[i][1] ^= v;
        state[i][2] ^= u;
        state[i][3] ^= v;
    }
    return mixColumns(state);
};

// Convert byte array to 4x4 matrix (column-major order)
const bytes2matrix = (bytes) => {
    const matrix = [];
    for (let i = 0; i < 4; i++) {
        matrix[i] = [];
        for (let j = 0; j < 4; j++) {
            matrix[i][j] = bytes[i + 4 * j];
        }
    }
    return matrix;
};

// Convert 4x4 matrix to byte array (column-major order)
const matrix2bytes = (matrix) => {
    const bytes = [];
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            bytes[i + 4 * j] = matrix[i][j];
        }
    }
    return bytes;
};

// XOR two byte arrays element-wise
const xorBytes = (a, b) => a.map((byte, i) => byte ^ b[i]);

// Increment byte array as a big-endian counter
const incrementBytes = (bytes) => {
    const out = Array.from(bytes);
    for (let i = out.length - 1; i >= 0; i--) {
        if (out[i] === 0xFF) {
            out[i] = 0;
        } else {
            out[i] += 1;
            break;
        }
    }
    return new Uint8Array(out);
};

// Apply PKCS#7 padding to plaintext
const pad = (plaintext, blockSize = 16) => {
    const padding = blockSize - (plaintext.length % blockSize);
    return new Uint8Array([...plaintext, ...new Array(padding).fill(padding)]);
};

// Remove PKCS#7 padding from decrypted data
const unpad = (padded, blockSize = 16) => {
    if (padded.length === 0 || padded.length % blockSize !== 0) {
        throw new Error('Invalid padded data length');
    }
    
    const padding = padded[padded.length - 1];
    if (padding < 1 || padding > blockSize) {
        throw new Error('Invalid padding value');
    }
    
    // Verify all padding bytes are correct
    for (let i = padded.length - padding; i < padded.length; i++) {
        if (padded[i] !== padding) {
            throw new Error('Invalid padding bytes');
        }
    }
    
    return padded.slice(0, padded.length - padding);
};

// Split data into blocks of specified size
const splitBlocks = (data, blockSize = 16) => {
    assert(data.length % blockSize === 0, 'Data length must be a multiple of block size');
    const blocks = [];
    for (let i = 0; i < data.length; i += blockSize) {
        blocks.push(data.slice(i, i + blockSize));
    }
    return blocks;
};

// AES cipher implementation
class AES {
    static KEY_SIZE_TO_ROUNDS = { 16: 10, 24: 12, 32: 14 };
    
    constructor(key) {
        assert(
            key.length === 16 || key.length === 24 || key.length === 32,
            'Invalid key size: must be 16, 24, or 32 bytes'
        );
        
        this.key = key;
        this.rounds = AES.KEY_SIZE_TO_ROUNDS[key.length];
        this.keyMatrix = this.expandKey(this.key);
    }

    expandKey(key) {
        // For AES-128, 192, and 256, start with the key as columns
        const keyWords = [];
        for (let i = 0; i < key.length; i += 4) {
            keyWords.push([key[i], key[i + 1], key[i + 2], key[i + 3]]);
        }
        
        const nk = key.length / 4; // Number of 32-bit words in key
        const nb = 4; // Number of columns in state (always 4 for AES)
        const nr = this.rounds; // Number of rounds
        let rconIndex = 1;
        
        // Generate round keys
        while (keyWords.length < nb * (nr + 1)) {
            let word = [...keyWords[keyWords.length - 1]];
            
            if (keyWords.length % nk === 0) {
                // Apply key schedule core
                word = this.circularShift(word);
                word = this.mapToSBox(word);
                word[0] ^= R_CON[rconIndex];
                rconIndex++;
            } else if (nk > 6 && keyWords.length % nk === 4) {
                // Additional S-box for AES-256
                word = this.mapToSBox(word);
            }
            
            // XOR with word nk positions earlier
            word = xorBytes(word, keyWords[keyWords.length - nk]);
            keyWords.push(word);
        }
        
        // Group key words into 4x4 matrices for each round
        const expandedKey = [];
        for (let round = 0; round <= nr; round++) {
            const roundKey = [];
            for (let col = 0; col < nb; col++) {
                roundKey.push(keyWords[round * nb + col]);
            }
            expandedKey.push(roundKey);
        }
        
        return expandedKey;
    }

    encryptBlock(block) {
        assert(block.length === 16, 'Block must be 16 bytes');
        
        let state = bytes2matrix(block);
        state = addRoundKey(state, this.keyMatrix[0]);
        
        // Main rounds
        for (let i = 1; i < this.rounds; i++) {
            state = subBytes(state);
            state = shiftRows(state);
            state = mixColumns(state);
            state = addRoundKey(state, this.keyMatrix[i]);
        }
        
        // Final round (no MixColumns)
        state = subBytes(state);
        state = shiftRows(state);
        state = addRoundKey(state, this.keyMatrix[this.rounds]);
        
        return matrix2bytes(state);
    }

    encryptCBC(plaintext, iv) {
        assert(plaintext.length > 0, 'Plaintext must not be empty');
        assert(iv.length === 16, 'IV must be 16 bytes');
        
        const paddedData = pad(plaintext);
        const encryptedBlocks = [];
        let previousBlock = iv;
        
        for (const block of splitBlocks(paddedData)) {
            const xorBlock = xorBytes(block, previousBlock);
            const encryptedBlock = this.encryptBlock(xorBlock);
            encryptedBlocks.push(encryptedBlock);
            previousBlock = encryptedBlock;
        }
        
        return encryptedBlocks;
    }

    decryptBlock(block) {
        assert(block.length === 16, 'Block must be 16 bytes');
        
        let state = bytes2matrix(block);
        state = addRoundKey(state, this.keyMatrix[this.rounds]);
        
        // Main rounds
        for (let i = this.rounds - 1; i > 0; i--) {
            state = invShiftRows(state);
            state = invSubBytes(state);
            state = addRoundKey(state, this.keyMatrix[i]);
            state = invMixColumns(state);
        }
        
        // Final round (no InvMixColumns)
        state = invShiftRows(state);
        state = invSubBytes(state);
        state = addRoundKey(state, this.keyMatrix[0]);
        
        return matrix2bytes(state);
    }

    decryptCBC(encryptedBlocks, iv) {
        assert(encryptedBlocks.length > 0, 'Encrypted blocks must not be empty');
        assert(iv.length === 16, 'IV must be 16 bytes');
        
        const decryptedBlocks = [];
        let previousBlock = iv;
        
        for (const block of encryptedBlocks) {
            assert(block.length === 16, 'Block must be 16 bytes');
            const decryptedBlock = this.decryptBlock(block);
            const plaintextBlock = xorBytes(decryptedBlock, previousBlock);
            decryptedBlocks.push(plaintextBlock);
            previousBlock = block;
        }
        
        // Flatten blocks and remove padding
        const flattened = decryptedBlocks.reduce((acc, curr) => [...acc, ...curr], []);
        return unpad(flattened, 16);
    }

    circularShift(word) {
        return [word[1], word[2], word[3], word[0]];
    }
    
    mapToSBox(bytes) {
        return bytes.map(byte => S_BOX[byte]);
    }
}

// Derive key material using PBKDF2 with SHA-256
const pbkdf2 = async (password, salt, iterations) => {
    try {
        const encoder = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey(
            "raw",
            encoder.encode(password),
            { name: "PBKDF2" },
            false,
            ["deriveBits", "deriveKey"]
        );
        
        const derivedBits = await crypto.subtle.deriveBits(
            {
                name: "PBKDF2",
                salt: salt,
                iterations: iterations,
                hash: "SHA-256"
            },
            keyMaterial,
            384 // 48 bytes = 384 bits (16 for key + 16 for IV + 16 for HMAC)
        );
        
        return new Uint8Array(derivedBits);
    } catch (error) {
        throw new Error(`PBKDF2 key derivation failed: ${error.message}`);
    }
};

// Derive encryption key, IV, and HMAC key from password
const deriveKeyMaterial = async (password, salt, iterations = 100000) => {
    const stretched = await pbkdf2(password, salt, iterations);
    return {
        key: stretched.subarray(0, 16),
        iv: stretched.subarray(16, 32),
        hmacKey: stretched.subarray(32, 48)
    };
};

// Encrypt text using AES-CBC with PBKDF2 key derivation
const encrypt = async (text, password = 'a simple password') => {
    try {
        // Validate input
        if (!text) {
            throw new Error('Text to encrypt cannot be empty');
        }
        if (!password) {
            throw new Error('Password cannot be empty');
        }
        
        // Generate random salt
        const salt = crypto.getRandomValues(new Uint8Array(16));
        
        // Derive key material
        const { key, iv, hmacKey } = await deriveKeyMaterial(password, salt);
        
        // Initialize AES cipher
        const aes = new AES(key);
        
        // Convert text to bytes
        const encoder = new TextEncoder();
        const textBytes = encoder.encode(text);
        
        // Encrypt data
        const encryptedBlocks = aes.encryptCBC(textBytes, iv);
        
        // Combine all components into output
        const encryptedLength = encryptedBlocks.length * 16;
        const output = new Uint8Array(salt.length + hmacKey.length + iv.length + encryptedLength);
        
        output.set(salt, 0);
        output.set(hmacKey, salt.length);
        output.set(iv, salt.length + hmacKey.length);
        
        let offset = salt.length + hmacKey.length + iv.length;
        for (const block of encryptedBlocks) {
            output.set(block, offset);
            offset += 16;
        }
        
        // Store key globally for demo purposes (not recommended in production)
        if (typeof window !== 'undefined') {
            window.KEY = key;
        }
        
        return { output, key };
    } catch (error) {
        throw new Error(`Encryption failed: ${error.message}`);
    }
};

// Decrypt data using AES-CBC
const decrypt = (encryptedData, key) => {
    try {
        // Parse key if provided as string
        const keyBytes = typeof key === 'string' 
            ? new Uint8Array(key.split(',').map(Number))
            : new Uint8Array(key);
        
        assert(keyBytes.length === 16, 'Key must be 16 bytes');
        
        // Parse encrypted data if provided as string
        const data = typeof encryptedData === 'string'
            ? new Uint8Array(encryptedData.split(',').map(Number))
            : new Uint8Array(encryptedData);
        
        assert(data.length >= 48, 'Invalid encrypted data format');
        
        // Extract components
        const salt = data.subarray(0, 16);
        const hmacKey = data.subarray(16, 32);
        const iv = data.subarray(32, 48);
        const encryptedBytes = data.subarray(48);
        
        // Validate encrypted data length
        assert(
            encryptedBytes.length % 16 === 0,
            'Encrypted data length must be a multiple of 16'
        );
        
        // Split encrypted data into blocks
        const encryptedBlocks = [];
        for (let i = 0; i < encryptedBytes.length; i += 16) {
            encryptedBlocks.push(encryptedBytes.subarray(i, i + 16));
        }
        
        // Initialize AES cipher and decrypt
        const aes = new AES(keyBytes);
        const decrypted = aes.decryptCBC(encryptedBlocks, iv);
        
        // Convert bytes to text
        return new TextDecoder().decode(new Uint8Array(decrypted));
    } catch (error) {
        throw new Error(`Decryption failed: ${error.message}`);
    }
};

// Export for Node.js environment
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        AES,
        encrypt,
        decrypt,
        pbkdf2,
        deriveKeyMaterial
    };
}