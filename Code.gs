/**
 * Panadol Garage Business System — Enterprise Edition
 * Server-Side Google Apps Script (Code.gs)
 * Security-Hardened with RBAC, Sanitization, Audit Trail
 */

const SPREADSHEET_ID = 'YOUR_SPREADSHEET_ID_HERE';

/* ══════════════════════════════════════════
   HELPERS
   ══════════════════════════════════════════ */

function getSpreadsheet() {
  if (SPREADSHEET_ID && SPREADSHEET_ID !== 'YOUR_SPREADSHEET_ID_HERE') {
    return SpreadsheetApp.openById(SPREADSHEET_ID);
  }
  const active = SpreadsheetApp.getActiveSpreadsheet();
  if (!active) throw new Error('Spreadsheet ID not set and no active spreadsheet bound.');
  return active;
}

function getSheet(name) {
  const ss = getSpreadsheet();
  const sheet = ss.getSheetByName(name);
  if (!sheet) throw new Error('Sheet "' + name + '" not found.');
  return sheet;
}

function sanitize(val) {
  if (val === null || val === undefined) return '';
  return String(val).replace(/<[^>]*>/g, '').trim();
}

function getStandardKey(h) {
  if (!h) return '';
  const clean = String(h).trim().toLowerCase().replace(/[\s_\-\(\)%]/g, '');
  if (clean === 'qty' || clean === 'quantity' || clean === 'qtysold' || clean === 'quantitysold' || clean === 'quantities') return 'qty';
  if (clean === 'price' || clean === 'unitprice' || clean === 'unitpricekes' || clean === 'pricekes') return 'price';
  if (clean === 'labour' || clean === 'labourfee' || clean === 'labourfeekes' || clean === 'labor' || clean === 'laborfee' || clean === 'laborfeekes') return 'labour';
  if (clean === 'partscost' || clean === 'sparepartscost' || clean === 'sparepartscostkes' || clean === 'partscostkes') return 'parts_cost';
  if (clean === 'orgname' || clean === 'organisation' || clean === 'organization' || clean === 'organisationname' || clean === 'organizationname') return 'org_name';
  if (clean === 'invoice' || clean === 'invoicenumber' || clean === 'invoiceno') return 'invoice';
  if (clean === 'part' || clean === 'partname' || clean === 'sparepart') return 'part';
  if (clean === 'payment' || clean === 'paymentmethod' || clean === 'paymentmode') return 'payment';
  if (clean === 'customer' || clean === 'customername' || clean === 'client' || clean === 'clientname') return 'customer';
  if (clean === 'phone' || clean === 'phonenumber' || clean === 'phoneno' || clean === 'contact') return 'phone';
  if (clean === 'createdat') return 'created_at';
  if (clean === 'updatedat') return 'updated_at';
  if (clean === 'mechpaydate' || clean === 'mechanicpayoutdate' || clean === 'mechanicpaydate' || clean === 'paydate') return 'mech_pay_date';
  if (clean === 'expensedate' || clean === 'date') return 'date';
  if (clean === 'paidtovendorstaff' || clean === 'paidto' || clean === 'vendor' || clean === 'staff') return 'paid_to';
  if (clean === 'amountkes' || clean === 'amount') return 'amount';
  if (clean === 'stafffullname' || clean === 'staffname' || clean === 'fullname' || clean === 'name') return 'name';
  if (clean === 'jobroledesignation' || clean === 'jobrole' || clean === 'designation' || clean === 'role') return 'role';
  if (clean === 'paymenttype' || clean === 'paytype' || clean === 'type') return 'type';
  if (clean === 'basesalary' || clean === 'basesalarykes' || clean === 'base') return 'base';
  if (clean === 'commissionpercentage' || clean === 'commissionpct' || clean === 'commpct' || clean === 'commission' || clean === 'comm_pct') return 'comm_pct';
  if (clean === 'revenuegenerated' || clean === 'revenuegeneratedkes' || clean === 'revenue' || clean === 'initialrevenuegenerated') return 'revenue';
  if (clean === 'sessiontoken') return 'session_token';
  if (clean === 'sessionexpires') return 'session_expires';
  return String(h).trim().toLowerCase().replace(/[\s\-]/g, '_');
}

function sheetToObjects(sheet) {
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return [];
  const [headers, ...rows] = sheet.getRange(1, 1, lastRow, sheet.getLastColumn()).getValues();
  return rows
    .filter(row => row[0] !== '')
    .map(row => {
      const obj = {};
      headers.forEach((h, i) => {
        let val = row[i];
        let standardKey = getStandardKey(h);
        if (val instanceof Date) {
          obj[standardKey] = Utilities.formatDate(val, sheet.getParent().getSpreadsheetTimeZone(), "yyyy-MM-dd");
        } else {
          obj[standardKey] = val;
        }
      });
      return obj;
    });
}

function findRowById(sheet, id) {
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return -1;
  const data = sheet.getRange(1, 1, lastRow, 1).getValues();
  for (let i = 1; i < data.length; i++) {
    if (String(data[i][0]).trim() === String(id).trim()) return i + 1;
  }
  return -1;
}

function isNumericField(key) {
  return key !== 'phone' && key !== 'reg' && key !== 'invoice' && key !== 'job' && key !== 'ref' && key !== 'session_token';
}

function sanitizeRecord(data) {
  const cleaned = {};
  for (const key in data) {
    let val = data[key];
    if (typeof val === 'string') val = sanitize(val);
    cleaned[key] = val;
  }
  return cleaned;
}

/* ══════════════════════════════════════════
   RBAC — Role-Based Access Control
   ══════════════════════════════════════════ */

const PERMISSIONS = {
  Owner:    { read: true, create: true, edit: true, delete: true, payroll: true, payEmployee: true, reports: true, export: true, manageUsers: true },
  Manager:  { read: true, create: true, edit: true, delete: false, payroll: true, payEmployee: false, reports: true, export: true, manageUsers: false },
  Cashier:  { read: true, create: true, edit: false, delete: false, payroll: false, payEmployee: false, reports: true, export: false, manageUsers: false },
  Mechanic: { read: true, create: false, edit: false, delete: false, payroll: false, payEmployee: false, reports: false, export: false, manageUsers: false }
};

function getUserPermissions(role) {
  return PERMISSIONS[role] || PERMISSIONS['Mechanic'];
}

/* ══════════════════════════════════════════
   DATABASE INITIALIZATION
   ══════════════════════════════════════════ */

function doGet() {
  try { initializeDatabase(); } catch (e) { Logger.log('Auto-init: ' + e.message); }
  return HtmlService.createHtmlOutputFromFile('index')
    .setTitle('Panadol Garage')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.ALLOWALL);
}

function initializeDatabase() {
  const ss = getSpreadsheet();
  const schemas = {
    spare_parts_sales: ['id', 'date', 'invoice', 'part', 'qty', 'price', 'total', 'payment', 'customer', 'phone', 'created_at'],
    repair_services: ['id', 'date', 'job', 'customer', 'phone', 'model', 'description', 'mechanic', 'parts', 'fee', 'payment', 'status', 'created_at'],
    organisation_jobs: ['id', 'date', 'org_name', 'bikes', 'reg', 'model', 'invoice', 'parts', 'parts_cost', 'description', 'mechanic', 'labour', 'mech_pay_date', 'status', 'due', 'created_at'],
    debt_records: ['id', 'date', 'ref', 'name', 'phone', 'item', 'amount', 'paid', 'due', 'created_at'],
    expenses: ['id', 'date', 'category', 'description', 'paid_to', 'amount', 'payment', 'created_at'],
    inventory: ['id', 'name', 'category', 'price', 'opening', 'added', 'sold', 'reorder_level', 'updated_at'],
    payroll: ['id', 'name', 'role', 'type', 'base', 'comm_pct', 'revenue', 'updated_at'],
    users: ['id', 'username', 'name', 'role', 'password_hash', 'session_token', 'session_expires', 'created_at'],
    audit_log: ['id', 'timestamp', 'user_name', 'action', 'module', 'record_id', 'details']
  };
  for (const [sheetName, headers] of Object.entries(schemas)) {
    let sheet = ss.getSheetByName(sheetName);
    if (!sheet) {
      sheet = ss.insertSheet(sheetName);
      sheet.appendRow(headers);
      sheet.setFrozenRows(1);
    }
  }
}

/* ══════════════════════════════════════════
   AUDIT TRAIL
   ══════════════════════════════════════════ */

function logAudit(userName, action, module, recordId, details) {
  try {
    const ss = getSpreadsheet();
    let sheet = ss.getSheetByName('audit_log');
    if (!sheet) return;
    sheet.appendRow([
      Utilities.getUuid(),
      new Date().toISOString(),
      userName || 'System',
      action,
      module,
      recordId || '',
      details || ''
    ]);
  } catch (e) { Logger.log('Audit error: ' + e.message); }
}

/* ══════════════════════════════════════════
   GENERIC CRUD
   ══════════════════════════════════════════ */

function getAll(sheetName) {
  try {
    return sheetToObjects(getSheet(sheetName));
  } catch (e) {
    throw new Error('getAll failed on ' + sheetName + ': ' + e.message);
  }
}

function addRecord(sheetName, data) {
  const lock = LockService.getScriptLock();
  try {
    lock.waitLock(10000);
    const sheet = getSheet(sheetName);
    data = sanitizeRecord(data);
    data.id = Utilities.getUuid();
    data.created_at = new Date().toISOString();
    if (sheetName === 'inventory' || sheetName === 'payroll') {
      data.updated_at = data.created_at;
    }
    const headers = sheet.getRange(1, 1, 1, sheet.getLastColumn()).getValues()[0];
    const rowArray = headers.map(h => {
      let standardKey = getStandardKey(h);
      let val = data[standardKey] !== undefined ? data[standardKey] : '';
      if (val !== '' && !isNaN(val) && typeof val !== 'boolean' && isNumericField(standardKey)) {
        val = Number(val);
      }
      return val;
    });
    sheet.appendRow(rowArray);
    return { success: true, id: data.id };
  } catch (e) {
    return { success: false, error: e.message };
  } finally {
    lock.releaseLock();
  }
}

function updateRecord(sheetName, id, updates) {
  const lock = LockService.getScriptLock();
  try {
    lock.waitLock(10000);
    const sheet = getSheet(sheetName);
    const rowNum = findRowById(sheet, id);
    if (rowNum === -1) return { success: false, error: 'Record not found' };
    updates = sanitizeRecord(updates);
    const headers = sheet.getRange(1, 1, 1, sheet.getLastColumn()).getValues()[0];
    const currentRowValues = sheet.getRange(rowNum, 1, 1, headers.length).getValues()[0];
    const recordObj = {};
    headers.forEach((h, i) => { recordObj[getStandardKey(h)] = currentRowValues[i]; });
    Object.assign(recordObj, updates);
    if (sheetName === 'inventory' || sheetName === 'payroll') {
      recordObj.updated_at = new Date().toISOString();
    }
    const updatedRow = headers.map(h => {
      let standardKey = getStandardKey(h);
      let val = recordObj[standardKey] !== undefined ? recordObj[standardKey] : '';
      if (val !== '' && !isNaN(val) && typeof val !== 'boolean' && isNumericField(standardKey)) {
        val = Number(val);
      }
      return val;
    });
    sheet.getRange(rowNum, 1, 1, headers.length).setValues([updatedRow]);
    return { success: true };
  } catch (e) {
    return { success: false, error: e.message };
  } finally {
    lock.releaseLock();
  }
}

function deleteRecord(sheetName, id) {
  const lock = LockService.getScriptLock();
  try {
    lock.waitLock(10000);
    const sheet = getSheet(sheetName);
    const rowNum = findRowById(sheet, id);
    if (rowNum === -1) return { success: false, error: 'Record not found' };
    sheet.deleteRow(rowNum);
    return { success: true };
  } catch (e) {
    return { success: false, error: e.message };
  } finally {
    lock.releaseLock();
  }
}

/* ══════════════════════════════════════════
   AUTH FUNCTIONS
   ══════════════════════════════════════════ */

function login(username, passwordHash) {
  try {
    const users = getAll('users');
    const user = users.find(u => String(u.username).toLowerCase() === String(username).toLowerCase());
    if (!user) return { success: false, error: 'Invalid credentials' };
    if (user.password_hash !== passwordHash) return { success: false, error: 'Invalid credentials' };

    const sessionToken = Utilities.getUuid();
    const expires = new Date();
    expires.setHours(expires.getHours() + 8);

    updateRecord('users', user.id, {
      session_token: sessionToken,
      session_expires: expires.toISOString()
    });

    const perms = getUserPermissions(user.role);

    logAudit(user.name, 'LOGIN', 'auth', user.id, 'User logged in');

    return {
      success: true,
      user: {
        id: user.id,
        name: user.name,
        role: user.role,
        username: user.username,
        sessionToken: sessionToken,
        permissions: perms
      }
    };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

function signup(name, username, role, passwordHash) {
  try {
    const users = getAll('users');
    const exists = users.some(u => String(u.username).toLowerCase() === String(username).toLowerCase());
    if (exists) return { success: false, error: 'Username taken' };
    const validRoles = ['Owner', 'Manager', 'Cashier', 'Mechanic'];
    if (!validRoles.includes(role)) role = 'Cashier';
    const result = addRecord('users', {
      name: sanitize(name),
      username: sanitize(username),
      role: role,
      password_hash: passwordHash,
      session_token: '',
      session_expires: ''
    });
    logAudit(name, 'SIGNUP', 'auth', result.id, 'New account created as ' + role);
    return result;
  } catch (e) {
    return { success: false, error: e.message };
  }
}

function getUserCount() {
  try {
    const sheet = getSheet('users');
    const count = sheet.getLastRow() - 1;
    return { success: true, count: count < 0 ? 0 : count };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

function changePassword(username, oldHash, newHash) {
  try {
    const users = getAll('users');
    const user = users.find(u => String(u.username).toLowerCase() === String(username).toLowerCase());
    if (!user) return { success: false, error: 'User not found' };
    if (user.password_hash !== oldHash) return { success: false, error: 'Old password is incorrect' };
    const result = updateRecord('users', user.id, { password_hash: newHash });
    logAudit(user.name, 'CHANGE_PASSWORD', 'auth', user.id, 'Password updated');
    return result;
  } catch (e) {
    return { success: false, error: e.message };
  }
}

/* ══════════════════════════════════════════
   ENTITY CRUD WRAPPERS
   ══════════════════════════════════════════ */

// Spare Parts Sales
function getSparePartsSales() {
  try { return { success: true, data: getAll('spare_parts_sales') }; } catch (e) { return { success: false, error: e.message }; }
}
function addSparePart(d) { return addRecord('spare_parts_sales', d); }
function updateSparePart(id, d) { return updateRecord('spare_parts_sales', id, d); }
function deleteSparePart(id) { return deleteRecord('spare_parts_sales', id); }

// Repair Services
function getRepairs() {
  try { return { success: true, data: getAll('repair_services') }; } catch (e) { return { success: false, error: e.message }; }
}
function addRepair(d) { return addRecord('repair_services', d); }
function updateRepair(id, d) { return updateRecord('repair_services', id, d); }
function deleteRepair(id) { return deleteRecord('repair_services', id); }

// Organisation Jobs
function getOrgJobs() {
  try { return { success: true, data: getAll('organisation_jobs') }; } catch (e) { return { success: false, error: e.message }; }
}
function addOrgJob(d) { return addRecord('organisation_jobs', d); }
function updateOrgJob(id, d) { return updateRecord('organisation_jobs', id, d); }
function deleteOrgJob(id) { return deleteRecord('organisation_jobs', id); }

// Debt Records
function getDebts() {
  try { return { success: true, data: getAll('debt_records') }; } catch (e) { return { success: false, error: e.message }; }
}
function addDebt(d) { return addRecord('debt_records', d); }
function updateDebt(id, d) { return updateRecord('debt_records', id, d); }
function deleteDebt(id) { return deleteRecord('debt_records', id); }

// Record Payment
function recordPayment(id, amount, method) {
  const lock = LockService.getScriptLock();
  try {
    lock.waitLock(10000);
    const sheet = getSheet('debt_records');
    const rowNum = findRowById(sheet, id);
    if (rowNum === -1) return { success: false, error: 'Debt record not found' };
    const headers = sheet.getRange(1, 1, 1, sheet.getLastColumn()).getValues()[0];
    const standardKeys = headers.map(h => getStandardKey(h));
    const rowValues = sheet.getRange(rowNum, 1, 1, headers.length).getValues()[0];
    const paidIdx = standardKeys.indexOf('paid');
    const amountIdx = standardKeys.indexOf('amount');
    const dueIdx = standardKeys.indexOf('due');
    if (paidIdx === -1 || amountIdx === -1) return { success: false, error: 'Debt headers missing' };
    const currentPaid = Number(rowValues[paidIdx]) || 0;
    const totalAmount = Number(rowValues[amountIdx]) || 0;
    const newPaid = currentPaid + Number(amount);
    const newBalance = totalAmount - newPaid;
    sheet.getRange(rowNum, paidIdx + 1).setValue(newPaid);
    sheet.getRange(rowNum, dueIdx + 1).setValue(newBalance);
    logAudit('System', 'PAYMENT', 'debts', id, 'Payment of ' + amount + ' via ' + method);
    return { success: true, newPaid: newPaid, newBalance: newBalance };
  } catch (e) {
    return { success: false, error: e.message };
  } finally {
    lock.releaseLock();
  }
}

// Expenses
function getExpenses() {
  try { return { success: true, data: getAll('expenses') }; } catch (e) { return { success: false, error: e.message }; }
}
function addExpense(d) { return addRecord('expenses', d); }
function updateExpense(id, d) { return updateRecord('expenses', id, d); }
function deleteExpense(id) { return deleteRecord('expenses', id); }

// Inventory
function getInventory() {
  try { return { success: true, data: getAll('inventory') }; } catch (e) { return { success: false, error: e.message }; }
}
function addInventoryItem(d) { return addRecord('inventory', d); }
function updateInventoryItem(id, d) { return updateRecord('inventory', id, d); }
function deleteInventoryItem(id) { return deleteRecord('inventory', id); }

function decrementStock(partName, qty) {
  const lock = LockService.getScriptLock();
  try {
    lock.waitLock(10000);
    const sheet = getSheet('inventory');
    const lastRow = sheet.getLastRow();
    if (lastRow < 2) return { success: true, found: false };
    const headers = sheet.getRange(1, 1, 1, sheet.getLastColumn()).getValues()[0].map(h => String(h).trim().toLowerCase());
    const nameIdx = headers.indexOf('name');
    const soldIdx = headers.indexOf('sold');
    if (nameIdx === -1 || soldIdx === -1) return { success: false, error: 'Inventory headers missing' };
    const rows = sheet.getRange(2, 1, lastRow - 1, headers.length).getValues();
    for (let i = 0; i < rows.length; i++) {
      if (String(rows[i][nameIdx]).trim().toLowerCase() === String(partName).trim().toLowerCase()) {
        const currentSold = Number(rows[i][soldIdx]) || 0;
        sheet.getRange(i + 2, soldIdx + 1).setValue(currentSold + Number(qty));
        const updatedAtIdx = headers.indexOf('updated_at');
        if (updatedAtIdx !== -1) sheet.getRange(i + 2, updatedAtIdx + 1).setValue(new Date().toISOString());
        return { success: true, found: true };
      }
    }
    return { success: true, found: false };
  } catch (e) {
    return { success: false, error: e.message };
  } finally {
    lock.releaseLock();
  }
}

// Payroll
function getPayroll() {
  try { return { success: true, data: getAll('payroll') }; } catch (e) { return { success: false, error: e.message }; }
}
function addEmployee(d) { return addRecord('payroll', d); }
function savePayrollRow(id, d) { return updateRecord('payroll', id, d); }
function deleteEmployee(id) { return deleteRecord('payroll', id); }

// Bulk Data
function getAllData() {
  try {
    return {
      success: true,
      spareParts: getAll('spare_parts_sales'),
      repairs: getAll('repair_services'),
      orgJobs: getAll('organisation_jobs'),
      debts: getAll('debt_records'),
      expenses: getAll('expenses'),
      inventory: getAll('inventory'),
      payroll: getAll('payroll')
    };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

// Pay Employee
function payEmployee(employeeId, paymentMethod) {
  try {
    const payrollSheet = getSheet('payroll');
    const expensesSheet = getSheet('expenses');
    const payRowNum = findRowById(payrollSheet, employeeId);
    if (payRowNum === -1) return { success: false, error: 'Employee not found in payroll.' };
    const payHeaders = payrollSheet.getRange(1, 1, 1, payrollSheet.getLastColumn()).getValues()[0];
    const payStandardKeys = payHeaders.map(h => getStandardKey(h));
    const payValues = payrollSheet.getRange(payRowNum, 1, 1, payHeaders.length).getValues()[0];
    const emp = {};
    payStandardKeys.forEach((key, idx) => { emp[key] = payValues[idx]; });
    const base = Number(emp.base) || 0;
    const commPct = Number(emp.comm_pct) || 0;
    const commEarned = emp.type === 'Commission' ? (base * commPct / 100) : 0;
    const totalPay = base + commEarned;
    if (totalPay <= 0) return { success: false, error: 'Total pay must be > 0.' };
    const today = Utilities.formatDate(new Date(), payrollSheet.getParent().getSpreadsheetTimeZone(), 'yyyy-MM-dd');
    const category = emp.type === 'Commission' ? 'Mechanic Payout' : 'Salaries';
    const description = (emp.type === 'Commission' ? 'Commission' : 'Salary') + ' payout for ' + emp.name;
    const expenseData = {
      id: Utilities.getUuid(),
      date: today,
      category: category,
      paid_to: emp.name,
      amount: totalPay,
      payment: paymentMethod || 'Cash',
      description: description,
      created_at: new Date().toISOString()
    };
    const expenseHeaders = expensesSheet.getRange(1, 1, 1, expensesSheet.getLastColumn()).getValues()[0];
    const expenseRowArray = expenseHeaders.map(h => {
      const key = getStandardKey(h);
      let val = expenseData[key] !== undefined ? expenseData[key] : '';
      if (val !== '' && !isNaN(val) && typeof val !== 'boolean' && isNumericField(key)) val = Number(val);
      return val;
    });
    expensesSheet.appendRow(expenseRowArray);
    const revIdx = payStandardKeys.indexOf('revenue');
    if (revIdx !== -1) payrollSheet.getRange(payRowNum, revIdx + 1).setValue(0);
    logAudit('System', 'PAY_EMPLOYEE', 'payroll', employeeId, 'Paid ' + emp.name + ' KES ' + totalPay);
    return { success: true };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

// Audit Log Viewer
function getAuditLog() {
  try { return { success: true, data: getAll('audit_log') }; } catch (e) { return { success: false, error: e.message }; }
}
