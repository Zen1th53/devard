function unsafe(req: any, models: any) {
  const criteria = req.query.q;
  // ruleid: appsec.javascript.sequelize-request-sql
  models.sequelize.query(`SELECT * FROM Products WHERE name = '${criteria}'`);
  // ruleid: appsec.javascript.sequelize-request-sql
  models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`);
  // ok: appsec.javascript.sequelize-request-sql
  models.sequelize.query('SELECT * FROM Users WHERE email = :email', {replacements: {email: req.body.email}});
  // ok: appsec.javascript.sequelize-request-sql
  models.sequelize.query('SELECT * FROM Products');
}
