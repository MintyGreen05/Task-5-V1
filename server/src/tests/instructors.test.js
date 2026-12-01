import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import bcrypt from 'bcryptjs';
import request from 'supertest';
import app from '../app.js';
import { Instructor } from '../models/Instructor.js';

describe('instructor endpoints', () => {
  beforeEach(() => {
    jest.restoreAllMocks();
  });

  // These request-level cases mirror the walkthrough and must be rejected before any database lookup.
  it.each([
    [{ username: { $ne: null }, password: { $ne: null } }, 'not-equal bypass'],
    [{ username: { $gt: '' }, password: { $gt: '' } }, 'greater-than bypass'],
    [{ username: 'admin', password: { $regex: '^S' } }, 'password regex']
  ])('rejects login injection (%s)', async (credentials) => {
    const findOne = jest.spyOn(Instructor, 'findOne');

    const response = await request(app)
      .post('/api/instructors/login')
      .send(credentials);

    expect(response.status).toBe(400);
    expect(response.body).toEqual({
      message: 'MongoDB operators and dotted keys are not allowed in request input'
    });
    expect(findOne).not.toHaveBeenCalled();
  });

  it.each([
    ['role[$ne]', 'instructor'],
    ['$where', 'this.password.length>10'],
    ['$where', "this.apiKey && this.apiKey.indexOf('acl_live')===0"]
  ])('rejects operator injection in instructor search (%s)', async (key, value) => {
    const find = jest.spyOn(Instructor, 'find');

    const response = await request(app)
      .get('/api/instructors/search')
      .query({ [key]: value });

    expect(response.status).toBe(400);
    expect(response.body).toEqual({
      message: 'MongoDB operators and dotted keys are not allowed in request input'
    });
    expect(find).not.toHaveBeenCalled();
  });

  it('authenticates with a bcrypt hash and returns only public profile fields', async () => {
    const password = 'correct horse battery staple';
    const instructor = {
      _id: { toString: () => 'instructor-id' },
      name: 'Prof. Alice Smith',
      username: 'prof.smith',
      department: 'CS',
      role: 'instructor',
      password: await bcrypt.hash(password, 4),
      apiKey: 'private-key',
      privateEmail: 'private@example.edu',
      privatePhone: '555-0101'
    };
    const select = jest.fn().mockResolvedValue(instructor);
    const findOne = jest.spyOn(Instructor, 'findOne').mockReturnValue({ select });

    const response = await request(app)
      .post('/api/instructors/login')
      .send({ username: instructor.username, password });

    expect(response.status).toBe(200);
    expect(findOne).toHaveBeenCalledWith({ username: instructor.username });
    expect(select).toHaveBeenCalledWith('+password');
    expect(response.body.instructor).toEqual({
      id: 'instructor-id',
      name: instructor.name,
      username: instructor.username,
      department: instructor.department,
      role: instructor.role
    });
  });

  it('rejects an incorrect password for an existing username', async () => {
    const instructor = {
      password: await bcrypt.hash('correct-password', 4)
    };
    const select = jest.fn().mockResolvedValue(instructor);
    jest.spyOn(Instructor, 'findOne').mockReturnValue({ select });

    const response = await request(app)
      .post('/api/instructors/login')
      .send({ username: 'prof.smith', password: 'wrong-password' });

    expect(response.status).toBe(401);
    expect(response.body).toEqual({ message: 'Invalid credentials' });
  });

  it('searches by literal name text and returns only public fields', async () => {
    const find = jest.spyOn(Instructor, 'find');
    const records = [{
      _id: 'instructor-id',
      name: 'Prof. Alice Smith',
      username: 'prof.smith',
      department: 'CS',
      role: 'instructor',
      password: 'hash',
      apiKey: 'private-key',
      privateEmail: 'private@example.edu',
      privatePhone: '555-0101'
    }];
    const lean = jest.fn().mockResolvedValue(records);
    const select = jest.fn().mockReturnValue({ lean });
    find.mockReturnValue({ select });

    const response = await request(app)
      .get('/api/instructors/search')
      .query({ name: 'Smith' });

    expect(find).toHaveBeenCalledWith({ name: /Smith/i });
    expect(response.status).toBe(200);
    expect(response.body).toEqual({
      count: 1,
      instructors: [{
        _id: 'instructor-id',
        name: 'Prof. Alice Smith',
        username: 'prof.smith',
        department: 'CS',
        role: 'instructor'
      }]
    });
  });
});
