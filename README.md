# LeakTrace blockchain-ready prototype

## Files
- `app.py`: Streamlit PDF registration and investigation dashboard.
- `requirements.txt`: Streamlit, PyMuPDF, Web3.py.
- `blockchain/contracts/LeakTrace.sol`: Solidity registry and investigation-event contract.

## Deploy the contract
1. Install MetaMask and switch to Ethereum Sepolia.
2. Open https://remix.ethereum.org.
3. Create `LeakTrace.sol`, paste the contract source from `blockchain/contracts/LeakTrace.sol`.
4. Compile with Solidity 0.8.20 or compatible 0.8.x.
5. In Deploy & Run, choose Browser Extension / Injected Provider and deploy to Sepolia.
6. Copy the deployed contract address.

## Streamlit secrets
In Streamlit app settings, add:
```toml
RPC_URL = "https://ethereum-sepolia.publicnode.com"
CONTRACT_ADDRESS = "0xYOUR_DEPLOYED_CONTRACT_ADDRESS"
PRIVATE_KEY = "0xYOUR_DEDICATED_TESTNET_WALLET_PRIVATE_KEY"
```
Use a NEW, empty test-only wallet. Never use your personal wallet or a wallet containing real funds. Never commit secrets to GitHub.

The Streamlit transaction signer needs Sepolia test ETH. The contract currently permits any caller to register records; this is a classroom prototype, not production access control.

## Honest limitations
The smart contract stores SHA-256 fingerprints, salted recipient commitments, and investigation events. Private employee IDs and PDFs remain off-chain. This is a testnet prototype, not a production security system. SQLite on hosted ephemeral storage may not persist reliably across app restarts/redeployments; use persistent storage for production.
