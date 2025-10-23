const { SecretsManagerClient, GetSecretValueCommand } = require("@aws-sdk/client-secrets-manager");
const { Client } = require('pg');
const ethers = require('ethers');
const bcrypt = require('bcryptjs');
const speakeasy = require('speakeasy');
const crypto = require('crypto');
const jwt = require('jsonwebtoken'); // Import JWT library

// --- CONFIGURATION (Unchanged) ---
const SECRET_NAME = "CryoPaySecrets";
const secretsManager = new SecretsManagerClient({ region: "ap-south-1" });
let config;
async function getConfig() {
  if (config) return config;
  const command = new GetSecretValueCommand({ SecretId: SECRET_NAME });
  const data = await secretsManager.send(command);
  config = JSON.parse(data.SecretString);
  return config;
}
function encrypt(text, masterKey) { /* ... (code is unchanged) */ }

// --- LAMBDA HANDLER FUNCTIONS ---

exports.signupCustodial = async (event) => {
  const dbConfig = await getConfig();
  const client = new Client(dbConfig);
  try {
    const { firstName, lastName, email, password } = JSON.parse(event.body);
    if (!firstName || !lastName || !email || !password) {
      return { statusCode: 400, body: JSON.stringify({ message: "Missing required fields." }) };
    }
    const passwordHash = await bcrypt.hash(password, 10);
    
    // REAL DYNAMIC WALLET GENERATION
    const wallet = ethers.Wallet.createRandom();
    
    const { encryption_key } = dbConfig;
    const encryptedPrivateKey = encrypt(wallet.privateKey, encryption_key);
    
    await client.connect();
    const query = 'INSERT INTO users (first_name, last_name, email, password_hash, wallet_address, encrypted_private_key) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id;';
    const values = [firstName, lastName, email, passwordHash, wallet.address, encryptedPrivateKey];
    const result = await client.query(query, values);

    // After successful signup, issue a JWT
    const { jwt_secret } = dbConfig;
    const token = jwt.sign({ userId: result.rows[0].id }, jwt_secret, { expiresIn: '1h' });

    return {
      statusCode: 201,
      body: JSON.stringify({
        message: "Account created successfully.",
        token, // Send the JWT to the frontend
        walletAddress: wallet.address,
        privateKey: wallet.privateKey,
      }),
    };
  } catch (error) {
    console.error("Signup Error:", error);
    if (error.code === '23505') { return { statusCode: 409, body: JSON.stringify({ message: "Email already exists." }) }; }
    return { statusCode: 500, body: JSON.stringify({ message: "Internal server error." }) };
  } finally {
    await client.end();
  }
};

exports.loginCustodial = async (event) => {
  const dbConfig = await getConfig();
  const client = new Client(dbConfig);
  try {
    const { email, password } = JSON.parse(event.body);
    if (!email || !password) {
      return { statusCode: 400, body: JSON.stringify({ message: "Email and password are required." }) };
    }
    await client.connect();
    const result = await client.query('SELECT id, first_name, password_hash, is_two_factor_enabled FROM users WHERE email = $1;', [email]);
    if (result.rows.length === 0) {
      return { statusCode: 401, body: JSON.stringify({ message: "Invalid credentials." }) };
    }
    const user = result.rows[0];
    const isPasswordValid = await bcrypt.compare(password, user.password_hash);
    if (!isPasswordValid) {
      return { statusCode: 401, body: JSON.stringify({ message: "Invalid credentials." }) };
    }

    // If 2FA is enabled, don't issue a token yet. Tell the frontend to ask for a 2FA code.
    if (user.is_two_factor_enabled) {
      return {
        statusCode: 200,
        body: JSON.stringify({
          message: "2FA required.",
          twoFactorRequired: true,
        }),
      };
    }

    // If 2FA is not enabled, issue a JWT immediately.
    const { jwt_secret } = dbConfig;
    const token = jwt.sign({ userId: user.id }, jwt_secret, { expiresIn: '1h' });
    
    return {
      statusCode: 200,
      body: JSON.stringify({
        message: "Login successful.",
        token,
        user: { id: user.id, firstName: user.first_name },
      }),
    };
  } catch (error) {
    console.error("Login Error:", error);
    return { statusCode: 500, body: JSON.stringify({ message: "Internal server error." }) };
  } finally {
    await client.end();
  }
};

exports.generate2fa = async (event) => {
    // ... logic remains the same
};

exports.verify2fa = async (event) => {
  const dbConfig = await getConfig();
  const client = new Client(dbConfig);
  try {
    // For verification, we can accept email (on setup) or user ID (from a temporary token on login)
    const { email, token } = JSON.parse(event.body);
    await client.connect();
    const result = await client.query('SELECT id, two_factor_secret FROM users WHERE email = $1;', [email]);
    if (result.rows.length === 0) {
      return { statusCode: 404, body: JSON.stringify({ message: "User not found." }) };
    }
    const user = result.rows[0];
    
    // REAL 2FA VERIFICATION
    const verified = speakeasy.totp.verify({
      secret: user.two_factor_secret,
      encoding: 'ascii',
      token: token,
      window: 1, // Allows for a 30-second clock drift
    });

    if (verified) {
      await client.query('UPDATE users SET is_two_factor_enabled = TRUE WHERE id = $1;', [user.id]);
      
      // After successful 2FA, issue the final JWT
      const { jwt_secret } = dbConfig;
      const jwtToken = jwt.sign({ userId: user.id }, jwt_secret, { expiresIn: '1h' });

      return { statusCode: 200, body: JSON.stringify({ message: "2FA enabled successfully.", token: jwtToken }) };
    } else {
      // Send a specific error message as requested
      return { statusCode: 400, body: JSON.stringify({ message: "The code you entered is wrong. Please check it and try again." }) };
    }
  } catch (error) {
    console.error("2FA Verify Error:", error);
    return { statusCode: 500, body: JSON.stringify({ message: "Internal server error." }) };
  } finally {
    await client.end();
  }
};

