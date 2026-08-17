// SecureWatch AI — MongoDB Initialization Script
// Runs once when the MongoDB container first starts

db = db.getSiblingDB('securewatch_ai');

// Create collections with validators
db.createCollection('users');
db.createCollection('logs');
db.createCollection('alerts');
db.createCollection('incidents');
db.createCollection('threat_intel');
db.createCollection('audit_logs');

// Performance indexes
db.logs.createIndex({ timestamp: -1 });
db.logs.createIndex({ source_ip: 1 });
db.logs.createIndex({ severity: 1 });
db.logs.createIndex({ is_malicious: 1 });

db.alerts.createIndex({ timestamp: -1 });
db.alerts.createIndex({ severity: 1, status: 1 });
db.alerts.createIndex({ alert_id: 1 }, { unique: true, sparse: true });

db.users.createIndex({ email: 1 }, { unique: true });
db.users.createIndex({ username: 1 }, { unique: true });

db.threat_intel.createIndex({ ip_address: 1 }, { unique: true });
db.threat_intel.createIndex({ threat_score: -1 });

db.audit_logs.createIndex({ timestamp: -1 });
db.audit_logs.createIndex({ user_id: 1 });

print('SecureWatch AI: MongoDB initialized successfully');
