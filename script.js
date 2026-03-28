let privateKeyObj;

async function generateKeys() {
    const keyPair = await crypto.subtle.generateKey(
        {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["sign", "verify"]
    );

    const pub = await crypto.subtle.exportKey("spki", keyPair.publicKey);
    const priv = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

    document.getElementById("publicKey").value = btoa(String.fromCharCode(...new Uint8Array(pub)));
    document.getElementById("privateKey").value = btoa(String.fromCharCode(...new Uint8Array(priv)));

    privateKeyObj = keyPair.privateKey;
}
async function importPrivateKey() {
    const val = document.getElementById("privateKey").value;
    const keyData = Uint8Array.from(atob(val), c => c.charCodeAt(0));

    privateKeyObj = await crypto.subtle.importKey(
        "pkcs8",
        keyData,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        true,
        ["sign"]
    );
}

async function signMessage() {
    if (!privateKeyObj) await importPrivateKey();

    const msg = document.getElementById("message").value;

    const signature = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        privateKeyObj,
        new TextEncoder().encode(msg)
    );
     document.getElementById("signature").innerText = btoa(String.fromCharCode(...new Uint8Array(signature)));
}

async function signFile() {
    if (!privateKeyObj) await importPrivateKey();

    const file = document.getElementById("fileInput").files[0];
    const buffer = await file.arrayBuffer();

    const signature = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        privateKeyObj,
        buffer
    );

    document.getElementById("signature").innerText = btoa(String.fromCharCode(...new Uint8Array(signature)));
}
async function verifyMessageFunc() {
    const msg = document.getElementById("verifyMessage").value;
    const sigVal = document.getElementById("verifySignature").value;
    const pubVal = document.getElementById("verifyPublicKey").value;

    const signature = Uint8Array.from(atob(sigVal), c => c.charCodeAt(0));
    const pubKeyData = Uint8Array.from(atob(pubVal), c => c.charCodeAt(0));

    const key = await crypto.subtle.importKey(
        "spki",
        pubKeyData,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        true,
        ["verify"]
    );

    const isValid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        signature,
        new TextEncoder().encode(msg)
    );
     document.getElementById("result").innerText = isValid ? "Valid Text Signature" : "Invalid Text Signature";
}

async function verifyFile() {
    const sigVal = document.getElementById("verifySignature").value;
    const pubVal = document.getElementById("verifyPublicKey").value;
    const file = document.getElementById("verifyFileInput").files[0];

    const signature = Uint8Array.from(atob(sigVal), c => c.charCodeAt(0));
    const pubKeyData = Uint8Array.from(atob(pubVal), c => c.charCodeAt(0));

    const key = await crypto.subtle.importKey(
        "spki",
        pubKeyData,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        true,
        ["verify"]
    );
     const buffer = await file.arrayBuffer();

    const isValid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        signature,
        buffer
    );

    document.getElementById("result").innerText = isValid ? "Valid File Signature" : "Invalid File Signature";
}
