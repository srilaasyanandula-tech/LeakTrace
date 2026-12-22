import streamlit as st
import fitz
import hashlib
import secrets
import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path

st.set_page_config(page_title="LeakTrace | Document Forensics", page_icon="🔐", layout="wide")
DB_PATH = Path("leaktrace_demo.db")

ABI = [
 {"inputs":[{"internalType":"bytes32","name":"distributionId","type":"bytes32"},{"internalType":"bytes32","name":"fileHash","type":"bytes32"},{"internalType":"bytes32","name":"recipientCommitment","type":"bytes32"}],"name":"registerDistribution","outputs":[],"stateMutability":"nonpayable","type":"function"},
 {"inputs":[{"internalType":"bytes32","name":"distributionId","type":"bytes32"}],"name":"getDistribution","outputs":[{"internalType":"bytes32","name":"fileHash","type":"bytes32"},{"internalType":"bytes32","name":"recipientCommitment","type":"bytes32"},{"internalType":"uint256","name":"registeredAt","type":"uint256"},{"internalType":"address","name":"registeredBy","type":"address"},{"internalType":"bool","name":"exists","type":"bool"}],"stateMutability":"view","type":"function"},
 {"inputs":[{"internalType":"bytes32","name":"distributionId","type":"bytes32"},{"internalType":"bytes32","name":"uploadedFileHash","type":"bytes32"},{"internalType":"bool","name":"exactHashMatch","type":"bool"}],"name":"recordInvestigation","outputs":[],"stateMutability":"nonpayable","type":"function"}
]

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def as_bytes32(hex_hash: str) -> bytes:
    return bytes.fromhex(hex_hash)

def init_db():
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""CREATE TABLE IF NOT EXISTS distributions (
            token TEXT PRIMARY KEY, recipient_id TEXT NOT NULL, original_name TEXT NOT NULL,
            copy_hash TEXT NOT NULL, distribution_id TEXT NOT NULL, recipient_commitment TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, recipient_id TEXT,
            uploaded_hash TEXT NOT NULL, integrity TEXT NOT NULL, tx_hash TEXT,
            investigated_at TEXT NOT NULL)""")

def make_watermarked_pdf(pdf_bytes: bytes, token: str) -> bytes:
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    for page in doc:
        rect = page.rect
        page.insert_text(fitz.Point(36, rect.height - 24), f"LEAKTRACE-ID:{token}",
                         fontsize=8, color=(0.35, 0.35, 0.35), overlay=True)
    result = doc.tobytes(garbage=4, deflate=True)
    doc.close()
    return result

def extract_token(pdf_bytes: bytes):
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    found = []
    for page in doc:
        for line in page.get_text().splitlines():
            line = line.strip()
            if line.startswith("LEAKTRACE-ID:"):
                found.append(line.split("LEAKTRACE-ID:", 1)[1].strip())
    doc.close()
    return found[0] if found else None

def chain_configured():
    try:
        return bool(st.secrets["RPC_URL"] and st.secrets["CONTRACT_ADDRESS"] and st.secrets["PRIVATE_KEY"])
    except Exception:
        return False

def get_chain():
    from web3 import Web3
    rpc = st.secrets["RPC_URL"]
    w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 15}))
    if not w3.is_connected():
        raise RuntimeError("Cannot connect to the configured testnet RPC.")
    acct = w3.eth.account.from_key(st.secrets["PRIVATE_KEY"])
    contract = w3.eth.contract(address=Web3.to_checksum_address(st.secrets["CONTRACT_ADDRESS"]), abi=ABI)
    return w3, acct, contract

def send_contract_tx(w3, acct, fn):
    nonce = w3.eth.get_transaction_count(acct.address)
    tx = fn.build_transaction({
        "from": acct.address,
        "nonce": nonce,
        "chainId": w3.eth.chain_id,
        "gas": 350000,
        "gasPrice": w3.eth.gas_price
    })
    signed = acct.sign_transaction(tx)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=90)
    if receipt.status != 1:
        raise RuntimeError("Blockchain transaction reverted.")
    return tx_hash.hex()

def register_distribution(token, recipient, filename, copy_hash):
    # Salted recipient commitment: public chain receives only a hash, not employee ID.
    salt = secrets.token_hex(16)
    commitment = sha256_bytes((recipient + ":" + salt).encode())
    distribution_id = sha256_bytes(token.encode())
    tx_hash = None
    if chain_configured():
        w3, acct, contract = get_chain()
        tx_hash = send_contract_tx(
            w3, acct,
            contract.functions.registerDistribution(
                as_bytes32(distribution_id), as_bytes32(copy_hash), as_bytes32(commitment)
            )
        )
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""INSERT OR REPLACE INTO distributions
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (token, recipient, filename, copy_hash, distribution_id, commitment,
             datetime.now(timezone.utc).isoformat()))
    return tx_hash

def lookup_distribution(token):
    with sqlite3.connect(DB_PATH) as con:
        return con.execute("""SELECT recipient_id, original_name, copy_hash,
            distribution_id, recipient_commitment, created_at
            FROM distributions WHERE token=?""", (token,)).fetchone()

def record_investigation(token, recipient, uploaded_hash, integrity, distribution_id):
    tx_hash = None
    if chain_configured():
        w3, acct, contract = get_chain()
        tx_hash = send_contract_tx(
            w3, acct,
            contract.functions.recordInvestigation(
                as_bytes32(distribution_id), as_bytes32(uploaded_hash),
                uploaded_hash == lookup_distribution(token)[2]
            )
        )
    with sqlite3.connect(DB_PATH) as con:
        con.execute("""INSERT INTO investigations
            (token, recipient_id, uploaded_hash, integrity, tx_hash, investigated_at)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (token, recipient, uploaded_hash, integrity, tx_hash,
             datetime.now(timezone.utc).isoformat()))
    return tx_hash

init_db()
st.title("🔐 LeakTrace")
st.caption("Blockchain-Based Confidential Document Leak Attribution System")
if chain_configured():
    st.success("Blockchain configuration detected. Transactions will be submitted to the configured EVM testnet.")
else:
    st.warning("Blockchain is not configured yet. PDF forensics works locally in this app; add the three Streamlit secrets after deploying the contract to enable on-chain transactions.")

tab1, tab2, tab3 = st.tabs(["📄 Register & distribute", "🕵️ Investigate a leak", "📚 Records"])

with tab1:
    st.subheader("Register confidential PDF")
    uploaded = st.file_uploader("Upload a safe sample PDF", type=["pdf"], key="reg")
    recipients = st.text_input("Simulated recipient IDs", "EMP101, EMP102, EMP103")
    if uploaded:
        raw = uploaded.getvalue()
        original_hash = sha256_bytes(raw)
        st.caption("Original SHA-256")
        st.code(original_hash)
        if st.button("Generate copies and register on blockchain", type="primary"):
            ids = [x.strip() for x in recipients.split(",") if x.strip()]
            if not ids or len(ids) != len(set(ids)):
                st.error("Enter one or more unique recipient IDs.")
            else:
                st.session_state.generated = []
                for recipient in ids:
                    token = secrets.token_urlsafe(12)
                    personalized = make_watermarked_pdf(raw, token)
                    copy_hash = sha256_bytes(personalized)
                    try:
                        tx_hash = register_distribution(token, recipient, uploaded.name, copy_hash)
                        st.session_state.generated.append((recipient, token, personalized, copy_hash, tx_hash))
                    except Exception as e:
                        st.error(f"Could not register {recipient}: {e}")
                if st.session_state.generated:
                    st.success(f"Created {len(st.session_state.generated)} personalized copy/copies.")
    for recipient, token, data, digest, tx in st.session_state.get("generated", []):
        with st.container(border=True):
            st.write(f"**{recipient}**")
            st.caption(f"Watermark: {token}")
            st.caption(f"Personalized copy SHA-256: {digest}")
            if tx:
                st.write("Blockchain transaction:")
                st.code(tx)
                st.link_button("View transaction on Sepolia Etherscan", f"https://sepolia.etherscan.io/tx/{tx}")
            else:
                st.info("Saved locally; no blockchain transaction because testnet secrets are not configured.")
            st.download_button(f"Download {recipient} PDF", data,
                               file_name=f"LeakTrace_{recipient}.pdf", mime="application/pdf",
                               key=f"dl_{token}")

with tab2:
    st.subheader("Investigate suspected leaked PDF")
    suspect = st.file_uploader("Upload suspected PDF", type=["pdf"], key="suspect")
    if suspect and st.button("Investigate", type="primary"):
        try:
            data = suspect.getvalue()
            uploaded_hash = sha256_bytes(data)
            token = extract_token(data)
            st.write("Uploaded SHA-256")
            st.code(uploaded_hash)
            if not token:
                st.error("No LeakTrace watermark found.")
            else:
                st.write("Extracted watermark")
                st.code(token)
                row = lookup_distribution(token)
                if not row:
                    st.error("Watermark found, but local distribution mapping is unavailable.")
                else:
                    recipient, filename, registered_hash, distribution_id, commitment, created = row
                    match = uploaded_hash == registered_hash
                    integrity = "UNMODIFIED (exact hash match)" if match else "MODIFIED OR RE-SAVED (hash mismatch)"
                    chain_verified = False
                    chain_error = None
                    if chain_configured():
                        try:
                            w3, acct, contract = get_chain()
                            chain_row = contract.functions.getDistribution(as_bytes32(distribution_id)).call()
                            chain_verified = chain_row[4] and chain_row[0].hex() == registered_hash
                            if not chain_verified:
                                chain_error = "On-chain record missing or fingerprint mismatch."
                        except Exception as e:
                            chain_error = str(e)
                    c1, c2, c3 = st.columns(3)
                    c1.metric("Associated recipient", recipient)
                    c2.metric("File hash", "Exact match" if match else "Mismatch")
                    c3.metric("Blockchain", "Verified" if chain_verified else ("Not configured" if not chain_configured() else "Failed"))
                    st.write(f"Original filename: {filename}")
                    st.write(f"Distribution registered: {created}")
                    if chain_error:
                        st.warning(f"Blockchain verification issue: {chain_error}")
                    if chain_configured() and chain_verified:
                        st.success("Registered file fingerprint matches the blockchain record.")
                    tx = record_investigation(token, recipient, uploaded_hash, integrity, distribution_id)
                    if tx:
                        st.write("Investigation transaction")
                        st.code(tx)
                        st.link_button("View investigation on Etherscan", f"https://sepolia.etherscan.io/tx/{tx}")
                    st.warning("This identifies the distributed copy associated with the watermark; it does not prove who personally leaked it.")
        except Exception as e:
            st.error(f"Investigation failed: {e}")

with tab3:
    st.subheader("Private local records")
    with sqlite3.connect(DB_PATH) as con:
        rows = con.execute("SELECT recipient_id, original_name, copy_hash, created_at FROM distributions ORDER BY created_at DESC").fetchall()
        inv = con.execute("SELECT id, recipient_id, uploaded_hash, integrity, tx_hash, investigated_at FROM investigations ORDER BY id DESC").fetchall()
    st.markdown("**Distributions**")
    st.dataframe([{"Recipient":r,"Document":n,"Copy SHA-256":h,"Created":t} for r,n,h,t in rows], use_container_width=True)
    st.markdown("**Investigations**")
    st.dataframe([{"ID":i,"Recipient":r,"Uploaded hash":h,"Integrity":x,"Transaction":tx,"Time":t} for i,r,h,x,tx,t in inv], use_container_width=True)
st.divider()
st.caption("LeakTrace educational prototype • Sepolia testnet integration requires contract deployment and Streamlit secrets.")
