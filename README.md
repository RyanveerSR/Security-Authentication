# SafeVault Secure Web Application

## Project Overview

This project secures the SafeVault web application in three phases using Microsoft Copilot:

- **Input Validation & SQL Injection Prevention:**  
  Secure user input sanitization using the `xss` library and parameterized SQL queries to block injection attacks.

- **Authentication & Authorization:**  
  User login with bcrypt-hashed passwords, session-based authentication, and role-based access control (RBAC) protecting admin-only routes.

- **Debugging & Fixing Vulnerabilities:**  
  Identification and resolution of SQL injection and cross-site scripting (XSS) vulnerabilities through input sanitization and safe query practices.

- **Security Testing:**  
  Comprehensive automated tests simulating attack attempts (SQLi & XSS), verifying login flows, access control, and overall application robustness.

## How Microsoft Copilot Helped

Copilot was used extensively to generate secure code snippets, implement best practices in input sanitization, parameterized queries, password hashing, and role-based access control. Additionally, Copilot assisted in creating realistic and effective test cases to validate security defenses.

## Getting Started

### Prerequisites

- Node.js installed
- npm (Node Package Manager)

### Installation

1. Clone this repository:
