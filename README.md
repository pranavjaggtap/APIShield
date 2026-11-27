# APIShield — Intelligent Secure API Gateway

APIShield is an intelligent security gateway designed to monitor incoming API requests, detect suspicious activity, calculate contextual risk scores, and make security decisions before requests reach the downstream service.

The system combines multiple security detectors with a risk-scoring engine to provide a consolidated evaluation of API traffic.

## Key Features

- **JWT Authentication** — Validates authenticated requests using JSON Web Tokens.
- **Multi-Signal Detection** — Evaluates requests using five security detectors.
- **Contextual Risk Scoring** — Combines detected threat signals into an overall risk score.
- **Security Decision Engine** — Classifies requests into five decision levels.
- **Security Event Persistence** — Stores security evaluations for monitoring and analysis.
- **Dashboard** — Displays security events, risk scores, decisions, and detector results.
- **Quick Security Tests** — Provides test scenarios for evaluating gateway behavior.
- **Docker Support** — Supports running the application using Docker Compose.

## Security Detectors

APIShield currently evaluates requests using the following detectors:

| Detector | Purpose |
|---|---|
| SQL Injection | Detects suspicious SQL injection patterns |
| Cross-Site Scripting (XSS) | Detects potentially malicious script-related input |
| Bot Automation | Identifies suspicious automation-related request characteristics |
| Frequency Abuse | Detects excessive request activity |
| Replay Attack | Detects suspicious repeated request patterns |

All five detectors are evaluated as part of the security pipeline. Their individual results are combined into a consolidated security evaluation.

## System Architecture

```text
Client Request
      |
      v
JWT Authentication
      |
      v
Security Detection Pipeline
      |
      +--> SQL Injection Detector
      +--> XSS Detector
      +--> Bot Automation Detector
      +--> Frequency Abuse Detector
      +--> Replay Attack Detector
      |
      v
Contextual Risk Scoring
      |
      v
Security Decision Engine
      |
      +--> ALLOW
      +--> MONITOR
      +--> CHALLENGE
      +--> THROTTLE
      +--> BLOCK
      |
      v
Security Event Persistence
      |
      v
Gateway Response / Downstream Routing
```

## Contextual Risk Scoring

APIShield uses a multi-signal risk aggregation approach to calculate the overall threat score.

The detector signals are combined using a Noisy-OR aggregation formula:

\[
T = 1 - \prod_{i=1}^{n}(1-s_i)
\]

Where:

- \(T\) = aggregated threat score
- \(s_i\) = severity score of an individual detector
- \(n\) = number of detector signals

The contextual risk engine can also incorporate contextual priors and route sensitivity multipliers.

The final risk score is normalized between 0 and 1 and displayed as a percentage in the dashboard.

For example, two detector signals with severity 0.90 produce an aggregated threat score of 0.99.

## Security Decision Levels

APIShield classifies requests according to their risk score.

| Decision | Risk Score |
|---|---:|
| ALLOW | Below 0.25 |
| MONITOR | 0.25 – below 0.50 |
| CHALLENGE | 0.50 – below 0.65 |
| THROTTLE | 0.65 – below 0.80 |
| BLOCK | 0.80 and above |

The security evaluation and decision are recorded for monitoring and analysis.

**Current enforcement status:** BLOCK decisions are enforced by the gateway. MONITOR, CHALLENGE, and THROTTLE decisions are currently recorded, but their corresponding enforcement mechanisms are not yet fully implemented.

## Technology Stack

### Backend
- Java 21
- Spring Boot
- Spring MVC
- REST APIs
- JWT Authentication

### Frontend
- React
- TypeScript
- Vite

### Security and Data
- Redis for frequency-abuse tracking
- Persistent security event storage
- Contextual risk scoring

### Tools
- Maven
- Docker
- Docker Compose
- Git and GitHub

## Running the Project

### Prerequisites

- Java 21
- Docker Desktop
- Node.js and npm
- Git

### Clone the Repository

```bash
git clone https://github.com/pranavjaggtap/APIShield.git
cd APIShield
```

### Run with Docker Compose

```bash
docker compose up -d --build
```

Check the running containers:

```bash
docker compose ps
```

View logs:

```bash
docker compose logs -f
```

To stop the services:

```bash
docker compose down
```

### Run the Frontend Separately

```bash
cd frontend
npm install
npm run dev
```

Open the local URL displayed by Vite in your terminal.

Refer to the repository's `.env.example` file and project configuration for required environment variables.

## Security Testing

APIShield includes quick test scenarios for:

- Normal API requests
- SQL injection attempts
- XSS attempts
- Replay attack patterns
- Bot automation behavior
- Frequency abuse
- Multi-signal attacks

The dashboard displays the recorded security evaluation, including the decision, contextual risk score, threat score, and individual detector results.

## Project Team

**Developed by:**
- Pranav Jagtap
- Riya Bhaskarwar
- Ishika Lanjewar
- Himanshu Punwatkar

**Guided by:**
Mrs. Vishakha Akhare

## Project Objective

The objective of APIShield is to provide an intelligent API security layer that evaluates incoming requests using multiple detection techniques, combines security signals into a unified risk score, and supports informed security decisions through a centralized gateway.
