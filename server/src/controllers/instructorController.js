import bcrypt from 'bcryptjs';
import Joi from 'joi';
import { Instructor } from '../models/Instructor.js';

const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(100).required(),
  password: Joi.string().min(1).max(128).required()
}).unknown(false);

// Restrict search to the UI's supported name field, rejecting unknown filters and operator-shaped values.
const searchSchema = Joi.object({
  name: Joi.string().trim().max(100).allow('')
}).unknown(false);

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body);
    if (error) return res.status(400).json({ message: error.message });

    const instructor = await Instructor.findOne({ username: value.username }).select('+password');

    if (!instructor || !(await bcrypt.compare(value.password, instructor.password))) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }

    return res.json({ instructor: publicProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select('name username department role')
      .sort({ name: 1 })
      .lean();
    res.json({ instructors: instructors.map(publicDirectoryEntry) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors/search
export async function searchInstructors(req, res, next) {
  try {
    const { value, error } = searchSchema.validate(req.query);
    if (error) return res.status(400).json({ message: error.message });

    // Escape user text before using it as a regex so search remains literal, not user-controlled query syntax.
    const filter = value.name
      ? { name: new RegExp(escapeRegex(value.name), 'i') }
      : {};
    const instructors = await Instructor.find(filter)
      .select('name username department role')
      .lean();
    const publicInstructors = instructors.map(publicDirectoryEntry);
    res.json({ count: publicInstructors.length, instructors: publicInstructors });
  } catch (err) {
    next(err);
  }
}

function publicProfile(doc) {
  // Build response allowlists so newly added or selected secret fields cannot leak by accident.
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

function publicDirectoryEntry(doc) {
  return {
    _id: doc._id,
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
