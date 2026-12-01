import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';

// Instructor Portal account.
//
// Security notes:
//   - `password` is stored as a bcrypt hash (hashed in the pre('save') hook).
//   - Secret fields (`password`, `apiKey`, `privateEmail`, `privatePhone`) use
//     `select: false`, so they are never loaded by a query unless the code
//     explicitly opts in with `.select('+field')`. A forgotten projection can
//     therefore never leak them.
const instructorSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    username: { type: String, required: true, unique: true, trim: true },
    password: { type: String, required: true, select: false },
    department: { type: String, trim: true },
    role: { type: String, enum: ['instructor', 'superadmin'], default: 'instructor' },

    // Private fields — never part of any public response.
    apiKey: { type: String, select: false },
    privateEmail: { type: String, select: false },
    privatePhone: { type: String, select: false }
  },
  { timestamps: true }
);

// Hash the password whenever it is set/changed.
instructorSchema.pre('save', async function hashPassword(next) {
  if (!this.isModified('password')) return next();
  try {
    this.password = await bcrypt.hash(this.password, 10);
    next();
  } catch (err) {
    next(err);
  }
});

instructorSchema.methods.comparePassword = function comparePassword(candidate) {
  return bcrypt.compare(candidate, this.password);
};

// Defence in depth: even if a secret field is ever loaded, strip it whenever a
// document is serialised.
const SECRET_FIELDS = ['password', 'apiKey', 'privateEmail', 'privatePhone'];
function stripSecrets(_doc, ret) {
  for (const f of SECRET_FIELDS) delete ret[f];
  return ret;
}
instructorSchema.set('toJSON', { transform: stripSecrets });

export const Instructor = mongoose.model('Instructor', instructorSchema);
