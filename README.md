# Phase 3 Project 2: Authenticated Multi-Tenant API

A production-grade authentication system built with FastAPI and PostgreSQL. Implements both JWT token authentication for admin users and API key management for client machine-to-machine access. Includes usage tracking and rate limiting per client.

---

## What It Does

This API adds a full authentication and access control layer on top of a FastAPI service. Each client gets their own API key. Requests without a valid key are rejected. Admin users log in with JWT tokens. Usage is tracked per client and rate limiting prevents abuse.

---

## Features

- **JWT Authentication:** admin users log in with email and password and receive a signed token valid for 30 minutes
- **API Key Management:** generate unique API keys per client, stored as SHA-256 hashes; never in plain text
- **Usage Tracking:** every request increments the client's request counter and records the last used timestamp
- **Rate Limiting:** clients are blocked after 10 requests per minute with a 429 error
- **Key Revocation:** admin can deactivate any client's key instantly
- **Multi-tenant Ready:** each request is tagged with the client identity for data isolation

---

## Tech Stack

- **FastAPI:** web framework
- **PostgreSQL:** database for users and API keys
- **SQLAlchemy:** ORM for database interaction
- **python-jose:** JWT token generation and verification
- **passlib + bcrypt:** password hashing
- **python-dotenv:** environment variable management

---

## Database Models

**User**; admin users who log in with JWT
| Column | Type | Description |
|--------|------|-------------|
| id | Integer | Primary key |
| name | String | User's name |
| email | String | Unique, used for login |
| password | String | bcrypt hashed |
| role | String | admin or client |
| is_active | Boolean | defaults to True |
| created_at | DateTime | auto timestamp |

**APIKey**; client machine access keys
| Column | Type | Description |
|--------|------|-------------|
| id | Integer | Primary key |
| client_name | String | Name of the client |
| key_hash | String | SHA-256 hash of the raw key |
| is_active | Boolean | False when revoked |
| requests | Integer | Total request count |
| last_used | DateTime | Last request timestamp |
| created_at | DateTime | auto timestamp |

---

## API Endpoints

| Method | Endpoint | Auth Required | Description |
|--------|----------|---------------|-------------|
| GET | `/health` | None | Public health check |
| POST | `/login` | None | Admin login, returns JWT token |
| POST | `/clients` | JWT | Create a new client and generate API key |
| GET | `/clients` | JWT | List all clients and usage stats |
| DELETE | `/clients/{id}` | JWT | Revoke a client's API key |
| GET | `/data` | API Key | Protected endpoint requiring valid API key |

---

## How Authentication Works

### JWT Flow
1. Admin sends email and password to `POST /login`
2. Server verifies credentials against the database
3. Server generates a signed JWT token containing the user's email and role
4. Admin includes the token in subsequent requests as `Authorization: Bearer <token>`
5. Token expires after 30 minutes; admin must log in again

### API Key Flow
1. Admin creates a client via `POST /clients` using their JWT token
2. Server generates a random 32-byte key using `secrets.token_urlsafe(32)`
3. The raw key is shown once and never stored; only its SHA-256 hash is saved
4. Client includes the key in requests as `X-API-Key: <key>`
5. Server hashes the incoming key and looks up the hash in the database

### Rate Limiting
Uses a sliding window algorithm. Each API key is allowed 10 requests per 60-second window. Exceeding the limit returns a `429 Too Many Requests` error.

---

## Screenshots

### API Documentation
![API Docs](https://imgur.com/xHGBGFJ)

### JWT Login 
![Login](https://imgur.com/w0gUBhZ)


---

## Environment Variables

Add these to your `.env` file: