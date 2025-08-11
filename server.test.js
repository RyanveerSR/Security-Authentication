const request = require('supertest');
const app = require('./server');

describe('SafeVault Security & Access Control Tests', () => {
  let agent = request.agent(app);

  test('Register new user securely', async () => {
    const res = await request(app).post('/register').send({
      username: 'testuser',
      email: 'testuser@example.com',
      password: 'testpass123'
    });
    expect(res.statusCode).toBe(200);
    expect(res.text).toBe('User registered securely!');
  });

  test('Block SQL injection login attempt', async () => {
    const res = await request(app).post('/login').send({
      username: "admin' OR '1'='1",
      password: 'anything'
    });
    expect(res.statusCode).toBe(401);
    expect(res.text).toBe('Invalid credentials');
  });

  test('Block XSS payload in registration and login output', async () => {
    const xssPayload = `<script>alert('XSS')</script>`;

    const regRes = await request(app).post('/register').send({
      username: xssPayload,
      email: 'xss@example.com',
      password: 'pass1234'
    });
    expect(regRes.statusCode).toBe(200);
    expect(regRes.text).toContain('User registered securely!');

    const loginRes = await request(app).post('/login').send({
      username: xssPayload,
      password: 'pass1234'
    });
    expect(loginRes.statusCode).toBe(200);
    expect(loginRes.text).not.toContain(xssPayload);
    expect(loginRes.text).toContain('Welcome');
  });

  test('User can login and access dashboard', async () => {
    await agent.post('/login').send({ username: 'testuser', password: 'testpass123' });
    const dashRes = await agent.get('/dashboard');
    expect(dashRes.statusCode).toBe(200);
    expect(dashRes.text).toContain('testuser');
  });

  test('User cannot access admin route', async () => {
    const adminRes = await agent.get('/admin');
    expect(adminRes.statusCode).toBe(403);
    expect(adminRes.text).toBe('Forbidden: Admins only');
  });

  test('Admin can login and access admin route', async () => {
    const adminAgent = request.agent(app);
    await adminAgent.post('/login').send({ username: 'admin', password: 'adminpass' });
    const res = await adminAgent.get('/admin');
    expect(res.statusCode).toBe(200);
    expect(res.text).toBe('Welcome to the Admin Dashboard. Only admins can see this.');
  });
});
