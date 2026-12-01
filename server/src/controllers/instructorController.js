import Joi from 'joi';
import { Instructor } from '../models/Instructor.js';

// =============================================================================
//  INSTRUCTOR PORTAL CONTROLLER  —  hardened against NoSQL injection
// =============================================================================
//
// Two layers of defence:
//   1. express-mongo-sanitize (app-wide, see app.js) strips any key starting
//      with `$` or containing `.` from req.body / req.query / req.params, so
//      operators like $ne, $gt, $regex, $where can never reach a query.
//   2. Joi (here) validates the *shape and type* of each input: credentials
//      must be plain strings, and search only accepts an allow-list of fields.
//      Anything else (objects, arrays, unknown keys) is rejected with 400.
//
// Sanitize removes dangerous keys; Joi enforces what valid input looks like.
// On top of that: passwords are bcrypt-hashed and compared in code (never in
// the query), and responses only ever contain public fields.
// =============================================================================

// Fields any client is allowed to see.
const PUBLIC_FIELDS = 'name department role';

// What the logged-in instructor gets back about themselves. No password, no
// apiKey, no private contact info — those must never be sent to a browser
// (the client keeps this object in localStorage).
function publicProfile(doc) {
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(64).required(),
  password: Joi.string().min(1).max(128).required()
});

// Only these fields are searchable, and only as plain strings.
const searchSchema = Joi.object({
  name: Joi.string().trim().max(64),
  department: Joi.string().trim().max(64)
});

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body, { stripUnknown: true });
    if (error) {
      return res.status(400).json({ message: 'username and password must be non-empty strings' });
    }

    // Look the account up by username ONLY (a validated string), then verify
    // the password with bcrypt. The password is never used in a query, so it
    // cannot be turned into a $regex oracle.
    const instructor = await Instructor.findOne({ username: value.username }).select('+password');

    const ok = instructor ? await instructor.comparePassword(value.password) : false;
    if (!ok) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    return res.json({ instructor: publicProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
// Public directory, limited to public fields.
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ instructors });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors/search?name=Smith&department=Math
export async function searchInstructors(req, res, next) {
  try {
    // stripUnknown: any non-searchable key (role, username, password, …) is
    // silently dropped instead of reaching the filter.
    const { value, error } = searchSchema.validate(req.query, { stripUnknown: true });
    if (error) {
      return res.status(400).json({ message: error.message });
    }

    // Build the filter ourselves from validated strings — never pass req.query
    // through. User input is regex-escaped so it is matched literally
    // (case-insensitive "contains").
    const filter = {};
    if (value.name) filter.name = { $regex: escapeRegex(value.name), $options: 'i' };
    if (value.department) {
      filter.department = { $regex: `^${escapeRegex(value.department)}$`, $options: 'i' };
    }

    const instructors = await Instructor.find(filter)
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ count: instructors.length, instructors });
  } catch (err) {
    next(err);
  }
}
