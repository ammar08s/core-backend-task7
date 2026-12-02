export function authenticate(db, tokens) {
  return async (req, res, next) => {
    const bearer = /^Bearer ([^\s]+)$/i.exec(req.get('Authorization') ?? '');
    const userId = tokens.verify(bearer?.[1], 'access');
    if (!userId) return res.status(401).json({ error: 'Valid access token required' });

    const { rows: [user] } = await db.query(
      'SELECT id, email, role FROM auth_users WHERE id = $1',
      [userId],
    );
    if (!user) return res.status(401).json({ error: 'Valid access token required' });

    req.user = user;
    next();
  };
}

export function authorize(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}
