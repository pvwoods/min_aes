// AES.js - Implementation of AES encryption and decryption

'use strict';

let crypto;
if (typeof window === 'undefined') {
    crypto = require('crypto');
} else {
    crypto = window.crypto || window.msCrypto;
}
// Using crypto library

// S-Box, Inverse S-Box, and Rcon values used in AES
// These are constants used in the AES algorithm for substitution and key expansion.
let s_box = [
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

let inv_s_box = [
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

let r_con = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    0x2F, 0x5E, 0xBC, 0x63, 0xC6, 0x97, 0x35, 0x6A,
    0xD4, 0xB3, 0x7D, 0xFA, 0xEF, 0xC5, 0x91, 0x39
];

function assert(condition, message) {
    if (!condition) {
        throw new Error(message || "Assertion failed");
    }
}

function addRoundKey(state, roundKey) {
    // XOR the state with the round key
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            state[i][j] ^= roundKey[i][j];
        }
    }
    return state;
}

function subBytes(state) {
    // Apply the S-Box substitution to each byte in the state
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            state[i][j] = s_box[state[i][j]];
        }
    }
    return state;
}

function invSubBytes(state) {
    // Apply the Inverse S-Box substitution to each byte in the state
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            state[i][j] = inv_s_box[state[i][j]];
        }
    }
    return state;
}

function shiftRows(s) {
    // s is column-major: s[col][row]
    // Row 1: left by 1
    {
        const r = 1;
        const row = [s[0][r], s[1][r], s[2][r], s[3][r]];
        const rot = [row[1], row[2], row[3], row[0]];
        s[0][r] = rot[0]; s[1][r] = rot[1]; s[2][r] = rot[2]; s[3][r] = rot[3];
    }
    // Row 2: left by 2
    {
        const r = 2;
        const row = [s[0][r], s[1][r], s[2][r], s[3][r]];
        const rot = [row[2], row[3], row[0], row[1]];
        s[0][r] = rot[0]; s[1][r] = rot[1]; s[2][r] = rot[2]; s[3][r] = rot[3];
    }
    // Row 3: left by 3 (i.e., right by 1)
    {
        const r = 3;
        const row = [s[0][r], s[1][r], s[2][r], s[3][r]];
        const rot = [row[3], row[0], row[1], row[2]];
        s[0][r] = rot[0]; s[1][r] = rot[1]; s[2][r] = rot[2]; s[3][r] = rot[3];
    }
    return s;
}

function invShiftRows(s) {
    // s is column-major: s[col][row]
    // Row 1: right by 1
    {
        const r = 1;
        const row = [s[0][r], s[1][r], s[2][r], s[3][r]];
        const rot = [row[3], row[0], row[1], row[2]];
        s[0][r] = rot[0]; s[1][r] = rot[1]; s[2][r] = rot[2]; s[3][r] = rot[3];
    }
    // Row 2: right by 2
    {
        const r = 2;
        const row = [s[0][r], s[1][r], s[2][r], s[3][r]];
        const rot = [row[2], row[3], row[0], row[1]];
        s[0][r] = rot[0]; s[1][r] = rot[1]; s[2][r] = rot[2]; s[3][r] = rot[3];
    }
    // Row 3: right by 3 (i.e., left by 1)
    {
        const r = 3;
        const row = [s[0][r], s[1][r], s[2][r], s[3][r]];
        const rot = [row[1], row[2], row[3], row[0]];
        s[0][r] = rot[0]; s[1][r] = rot[1]; s[2][r] = rot[2]; s[3][r] = rot[3];
    }
    return s;
}

// xtime function used in AES for multiplying by 2 in GF(2^8)
function xtime(a) {
    return (((a << 1) ^ ((a & 0x80) ? 0x1B : 0)) & 0xFF);
}

// SubBytes transformation using the S-Box
function mixSingleColumn(column) {
    let a = column[0];
    let b = column[1];
    let c = column[2];
    let d = column[3];

    let t = a ^ b ^ c ^ d;

    return [
        a ^ t ^ xtime(a ^ b),
        b ^ t ^ xtime(b ^ c),
        c ^ t ^ xtime(c ^ d),
        d ^ t ^ xtime(d ^ a)
    ];
}

function mixColumns(state) {
    for (let i = 0; i < 4; i++) {
        state[i] = mixSingleColumn(state[i]);
    }
    return state;
}

function invMixColumns(state) {
    for (let i = 0; i < 4; i++) {
        let u = xtime(xtime(state[i][0] ^ state[i][2]));
        let v = xtime(xtime(state[i][1] ^ state[i][3]));
        state[i][0] ^= u;
        state[i][1] ^= v;
        state[i][2] ^= u;
        state[i][3] ^= v;
    }
    return mixColumns(state);
}

function bytes2matrix(bytes) {
    let matrix = [];
    for (let i = 0; i < 4; i++) {
        matrix[i] = [];
        for (let j = 0; j < 4; j++) {
            matrix[i][j] = bytes[i + 4 * j];
        }
    }
    return matrix;
}

function matrix2bytes(matrix) {
    let bytes = [];
    for (let i = 0; i < 4; i++) {
        for (let j = 0; j < 4; j++) {
            bytes[i + 4 * j] = matrix[i][j];
        }
    }
    return bytes;
}

function zipped_xor(a, b) {
    return a.map((byte, i) => byte ^ b[i]);
}

function incr_bytes(bytes) {
    let out = Array.from(bytes);
    for (let i = out.length - 1; i >= 0; i--) {
        if (out[i] === 0xFF) {
            out[i] = 0;
        } else {
            out[i] += 1;
            break;
        }
    }
    return new Uint8Array(out);
}

// pads the plaintext to be a multiple of the block size
function pad(plaintext, blockSize = 16) {
    let padding = blockSize - (plaintext.length % blockSize);
    return new Uint8Array([...plaintext, ...new Array(padding).fill(padding)]);
}

function unpad(padded, blockSize = 16) {
    if (padded.length === 0 || padded.length % blockSize !== 0) {
        throw new Error('Invalid padded data length');
    }

    let padding = padded[padded.length - 1];
    if (padding < 1 || padding > blockSize) {
        throw new Error('Invalid padding');
    }

    // Optional: verify all padding bytes match
    for (let i = padded.length - padding; i < padded.length; i++) {
        if (padded[i] !== padding) {
            throw new Error('Invalid padding bytes');
        }
    }

    return padded.slice(0, padded.length - padding);
}

function split_blocks(data, blockSize = 16, padding = true) {
    assert(data.length % blockSize === 0 || !padding, 'Data length must be a multiple of block size');
    let out = [];
    for(let i = 0; i < data.length; i += blockSize) {
        let block = data.slice(i, i + blockSize);
        out.push(block);
    }
    return out;
}

class AES {

    static KEY_SIZE_TO_ROUNDS = {16: 10, 24: 12, 32: 14};

    constructor(key) {
        this.key = key;
        assert(key.length === 16 || key.length === 24 || key.length === 32, 'Invalid key size');
        this.rounds = AES.KEY_SIZE_TO_ROUNDS[key.length];
        this.key_matrix = this.expandKey(this.key);

    }

    expandKey(key) {
        // Convert key bytes to columns (words)
        let key_columns = [];
        for (let i = 0; i < key.length; i += 4) {
            key_columns.push([key[i], key[i+1], key[i+2], key[i+3]]);
        }
        
        let iterations = Math.floor(key.length / 4);
        let i = 1;
        while(key_columns.length < (4 * (this.rounds + 1))) {
            let word = key_columns[key_columns.length - 1];
            if(key_columns.length % iterations === 0) {
                word = this.circularShift(word);
                word = this.mapToSBox(word);
                word[0] ^= r_con[i];
                i += 1;
            } else if(key.length === 32 && key_columns.length % iterations === 4) {
                word = this.mapToSBox(word);
            }
            word = zipped_xor(word, key_columns[key_columns.length - iterations]);
            key_columns.push(word);
        }
        // group key words in 4x4 matrix
        let expandedKey = [];
        for (let j = 0; j < key_columns.length; j += 4) {
            expandedKey.push(key_columns.slice(j, j + 4));
        }
        return expandedKey;
    }

    encrypt_block(block) {

        assert(block.length === 16, 'Block must be 16 bytes');

        let initial_state = bytes2matrix(block);
        initial_state = addRoundKey(initial_state, this.key_matrix[0]);

        for(let i = 1; i < this.rounds; i++) {
            initial_state = subBytes(initial_state);
            initial_state = shiftRows(initial_state);
            initial_state = mixColumns(initial_state);
            initial_state = addRoundKey(initial_state, this.key_matrix[i]);
        }

        initial_state = subBytes(initial_state);
        initial_state = shiftRows(initial_state);
        initial_state = addRoundKey(initial_state, this.key_matrix[this.rounds]);

        return matrix2bytes(initial_state);

    }

    encrypt_cbc(blocks, iv) {
        assert(blocks.length > 0, 'Blocks must not be empty');
        assert(iv.length === 16, 'IV must be 16 bytes');
        blocks = pad(blocks);
        let encrypted_blocks = [];
        let previous_block = iv;
        for (let block of split_blocks(blocks)) {
            assert(block.length === 16, 'Block must be 16 bytes');
            let xor_block = zipped_xor(block, previous_block);
            let encrypted_block = this.encrypt_block(xor_block);
            encrypted_blocks.push(encrypted_block);
            previous_block = encrypted_block;
        }
        return encrypted_blocks;
    }

    decrypt_block(block) {

        assert(block.length === 16, 'Block must be 16 bytes');

        let initial_state = bytes2matrix(block);

        initial_state = addRoundKey(initial_state, this.key_matrix[this.rounds]);
        for (let i = this.rounds - 1; i > 0; i--) {
            initial_state = invShiftRows(initial_state);
            initial_state = invSubBytes(initial_state);
            initial_state = addRoundKey(initial_state, this.key_matrix[i]);
            initial_state = invMixColumns(initial_state);
        }
        initial_state = invShiftRows(initial_state);
        initial_state = invSubBytes(initial_state);
        initial_state = addRoundKey(initial_state, this.key_matrix[0]);

        return matrix2bytes(initial_state);

    }

    decrypt_cbc(blocks, iv) {
        assert(blocks.length > 0, 'Blocks must not be empty');
        assert(iv.length === 16, 'IV must be 16 bytes');
        let decrypted_blocks = [];
        let previous_block = iv;
        for (let block of blocks) {
            assert(block.length === 16, 'Block must be 16 bytes');
            let decrypted_block = this.decrypt_block(block);
            let plaintext_block = zipped_xor(decrypted_block, previous_block);
            decrypted_blocks.push(plaintext_block);
            previous_block = block;
        }

        return unpad(
            decrypted_blocks.reduce((acc, curr) => acc.concat(curr), []),
            16
        );
    }

    circularShift(word) {
        return [word[1], word[2], word[3], word[0]];
    }

    mapToSBox(xs) {
        return xs.map(x => s_box[x]);
    }
}

async function pbkdf2(password, salt, iterations) {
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
        512 // 32+32 bytes = 64 bytes = 512 bits (AES-256 key + HMAC-256 key)
    );
    return new Uint8Array(derivedBits);
}

async function getKeyIV(password, salt, iterations = 100000) {
   const stretched = await pbkdf2(password, salt, iterations);
   const aesKey = stretched.subarray(0, 32);  // 32 bytes for AES-256
   const hmacKey = stretched.subarray(32, 64); // 32 bytes for HMAC-SHA256
   return { aesKey, hmacKey };
}

async function computeHMAC(key, data) {
    const cryptoKey = await crypto.subtle.importKey(
        "raw",
        key,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );
    const signature = await crypto.subtle.sign("HMAC", cryptoKey, data);
    return new Uint8Array(signature);
}

async function verifyHMAC(key, data, tag) {
    const expectedTag = await computeHMAC(key, data);
    // Constant-time comparison
    if (expectedTag.length !== tag.length) {
        return false;
    }
    let result = 0;
    for (let i = 0; i < expectedTag.length; i++) {
        result |= expectedTag[i] ^ tag[i];
    }
    return result === 0;
}

async function encryptWithHMAC(plaintext, aesKey, hmacKey) {
    // Validate input parameters
    if (aesKey.length !== 32) {
        throw new Error('AES key must be exactly 32 bytes (256 bits)');
    }
    if (hmacKey.length !== 32) {
        throw new Error('HMAC key must be exactly 32 bytes (256 bits)');
    }
    // Check keys are different
    let keysEqual = true;
    for (let i = 0; i < 32; i++) {
        if (aesKey[i] !== hmacKey[i]) {
            keysEqual = false;
            break;
        }
    }
    if (keysEqual) {
        throw new Error('AES and HMAC keys must be different');
    }
    
    // Generate random IV (16 bytes for AES)
    const iv = crypto.getRandomValues(new Uint8Array(16));
    
    // Encrypt with AES-256-CBC
    const aes = new AES(aesKey);
    const encoder = new TextEncoder();
    const plaintextBytes = encoder.encode(plaintext);
    const encryptedBlocks = aes.encrypt_cbc(plaintextBytes, iv);
    
    // Flatten encrypted blocks into single array
    const ciphertext = new Uint8Array(encryptedBlocks.length * 16);
    for (let i = 0; i < encryptedBlocks.length; i++) {
        ciphertext.set(encryptedBlocks[i], i * 16);
    }
    
    // Construct auth_data = iv || ciphertext
    const authData = new Uint8Array(iv.length + ciphertext.length);
    authData.set(iv, 0);
    authData.set(ciphertext, iv.length);
    
    // Compute HMAC tag
    const hmacTag = await computeHMAC(hmacKey, authData);
    
    // Return iv || ciphertext || hmac_tag
    const output = new Uint8Array(iv.length + ciphertext.length + hmacTag.length);
    output.set(iv, 0);
    output.set(ciphertext, iv.length);
    output.set(hmacTag, iv.length + ciphertext.length);
    
    return output;
}

async function encrypt(text, password = 'a simple password') {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const { aesKey, hmacKey } = await getKeyIV(password, salt);
    
    const encrypted = await encryptWithHMAC(text, aesKey, hmacKey);
    
    // Prepend salt to the output
    const output = new Uint8Array(salt.length + encrypted.length);
    output.set(salt, 0);
    output.set(encrypted, salt.length);
    
    if (typeof window !== 'undefined') {
        window.KEYS = { aesKey, hmacKey }; // Store keys for testing in browser
    }
    
    return { output, aesKey, hmacKey };
}

async function decryptWithHMAC(encryptedData, aesKey, hmacKey) {
    // Validate input parameters
    if (aesKey.length !== 32) {
        throw new Error('AES key must be exactly 32 bytes (256 bits)');
    }
    if (hmacKey.length !== 32) {
        throw new Error('HMAC key must be exactly 32 bytes (256 bits)');
    }
    
    // Parse input: IV (16 bytes) || Ciphertext (variable) || HMAC tag (32 bytes)
    if (encryptedData.length < 48) { // Minimum: 16 (IV) + 0 (empty ciphertext) + 32 (HMAC)
        throw new Error('Invalid encrypted data length');
    }
    
    const iv = encryptedData.subarray(0, 16);
    const hmacTag = encryptedData.subarray(encryptedData.length - 32);
    const ciphertext = encryptedData.subarray(16, encryptedData.length - 32);
    
    // Verify ciphertext is multiple of 16
    if (ciphertext.length % 16 !== 0) {
        throw new Error('Ciphertext length is not a multiple of block size');
    }
    
    // Reconstruct auth_data = iv || ciphertext
    const authData = new Uint8Array(iv.length + ciphertext.length);
    authData.set(iv, 0);
    authData.set(ciphertext, iv.length);
    
    // Verify HMAC
    const isValid = await verifyHMAC(hmacKey, authData, hmacTag);
    if (!isValid) {
        throw new Error('Authentication failed');
    }
    
    // Only decrypt if HMAC verification succeeds
    const aes = new AES(aesKey);
    const encryptedBlocks = [];
    for (let i = 0; i < ciphertext.length; i += 16) {
        encryptedBlocks.push(ciphertext.subarray(i, i + 16));
    }
    
    const decrypted = aes.decrypt_cbc(encryptedBlocks, iv);
    return new TextDecoder().decode(new Uint8Array(decrypted));
}

async function decrypt(encryptedDataWithSalt, aesKey, hmacKey) {
    // Parse input based on how it's provided
    let data;
    if (typeof encryptedDataWithSalt === 'string') {
        // If it's a string of comma-separated numbers
        data = new Uint8Array(encryptedDataWithSalt.split(',').map(Number));
    } else {
        data = encryptedDataWithSalt;
    }
    
    // If keys are provided as strings, convert them
    if (typeof aesKey === 'string') {
        aesKey = new Uint8Array(aesKey.split(',').map(Number));
    }
    if (typeof hmacKey === 'string') {
        hmacKey = new Uint8Array(hmacKey.split(',').map(Number));
    }
    
    // Extract salt (first 16 bytes) and encrypted data
    if (data.length < 64) { // Minimum: 16 (salt) + 16 (IV) + 0 (empty ciphertext) + 32 (HMAC)
        throw new Error('Invalid data length');
    }
    
    const salt = data.subarray(0, 16);
    const encryptedData = data.subarray(16);
    
    return await decryptWithHMAC(encryptedData, aesKey, hmacKey);
}

// Export for Node.js if running in Node environment
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        AES,
        encrypt,
        decrypt,
        encryptWithHMAC,
        decryptWithHMAC,
        computeHMAC,
        verifyHMAC,
        getKeyIV
    };
}