#!/usr/bin/env node

import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import logger from '../services/logger.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// 数据库适配器
const adapter = new JSONFile(join(__dirname, '../../data/users.json'));
const db = new Low(adapter, { users: [] });

// JWT密钥
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '24h';

class AuthManager {
  constructor() {
    this.init();
  }

  async init() {
    await db.read();
    
    // 初始化默认管理员账号
    if (!db.data.users || db.data.users.length === 0) {
      const defaultAdmin = await this.createUser({
        username: 'admin',
        password: 'Admin@123456',
        role: 'admin',
        email: 'admin@security-scanner.local',
        fullName: '系统管理员'
      });
      
      logger.info('创建默认管理员账号');
      logger.info(`用户名: admin | 密码: Admin@123456`);
      logger.warn('⚠️ 请立即登录并修改默认密码！');
    }
  }

  /**
   * 创建用户
   */
  async createUser(userData) {
    const { username, password, role = 'user', email, fullName } = userData;
    
    // 检查用户名是否存在
    const existing = db.data.users.find(u => u.username === username);
    if (existing) {
      throw new Error('用户名已存在');
    }

    // 密码强度验证
    if (!this.validatePassword(password)) {
      throw new Error('密码强度不足：至少8位，包含大小写字母、数字');
    }

    // 加密密码
    const hashedPassword = await bcrypt.hash(password, 10);

    const user = {
      id: this.generateId(),
      username,
      password: hashedPassword,
      role,
      email,
      fullName,
      createdAt: new Date().toISOString(),
      lastLogin: null,
      status: 'active',
      loginAttempts: 0,
      lockedUntil: null
    };

    db.data.users.push(user);
    await db.write();

    logger.info(`创建用户: ${username} (${role})`);

    // 返回不包含密码的用户信息
    const { password: _, ...userWithoutPassword } = user;
    return userWithoutPassword;
  }

  /**
   * 用户登录
   */
  async login(username, password, ipAddress) {
    await db.read();
    
    const user = db.data.users.find(u => u.username === username);
    
    // 用户不存在
    if (!user) {
      logger.warn(`登录失败: 用户不存在 - ${username} from ${ipAddress}`);
      throw new Error('用户名或密码错误');
    }

    // 账号被锁定
    if (user.lockedUntil && new Date(user.lockedUntil) > new Date()) {
      const minutesLeft = Math.ceil((new Date(user.lockedUntil) - new Date()) / 60000);
      throw new Error(`账号已锁定，请${minutesLeft}分钟后再试`);
    }

    // 账号被禁用
    if (user.status === 'disabled') {
      throw new Error('账号已被禁用，请联系管理员');
    }

    // 验证密码
    const isValid = await bcrypt.compare(password, user.password);
    
    if (!isValid) {
      // 登录失败计数
      user.loginAttempts = (user.loginAttempts || 0) + 1;
      
      // 5次失败后锁定30分钟
      if (user.loginAttempts >= 5) {
        user.lockedUntil = new Date(Date.now() + 30 * 60 * 1000).toISOString();
        await db.write();
        logger.warn(`账号已锁定: ${username} (失败次数: ${user.loginAttempts})`);
        throw new Error('登录失败次数过多，账号已锁定30分钟');
      }
      
      await db.write();
      logger.warn(`登录失败: 密码错误 - ${username} from ${ipAddress} (尝试: ${user.loginAttempts}/5)`);
      throw new Error('用户名或密码错误');
    }

    // 登录成功，重置计数
    user.loginAttempts = 0;
    user.lockedUntil = null;
    user.lastLogin = new Date().toISOString();
    user.lastLoginIp = ipAddress;
    await db.write();

    // 生成JWT Token
    const token = this.generateToken(user);

    // 记录登录日志
    await this.logLoginEvent(user, ipAddress, 'success');

    logger.info(`用户登录成功: ${username} from ${ipAddress}`);

    const { password: _, ...userWithoutPassword } = user;
    return {
      user: userWithoutPassword,
      token
    };
  }

  /**
   * 验证Token
   */
  verifyToken(token) {
    try {
      const decoded = jwt.verify(token, JWT_SECRET);
      return decoded;
    } catch (error) {
      if (error.name === 'TokenExpiredError') {
        throw new Error('Token已过期，请重新登录');
      }
      throw new Error('Token无效');
    }
  }

  /**
   * 生成JWT Token
   */
  generateToken(user) {
    const payload = {
      id: user.id,
      username: user.username,
      role: user.role
    };

    return jwt.sign(payload, JWT_SECRET, {
      expiresIn: JWT_EXPIRES_IN
    });
  }

  /**
   * 修改密码
   */
  async changePassword(userId, oldPassword, newPassword) {
    await db.read();
    
    const user = db.data.users.find(u => u.id === userId);
    if (!user) {
      throw new Error('用户不存在');
    }

    // 验证旧密码
    const isValid = await bcrypt.compare(oldPassword, user.password);
    if (!isValid) {
      throw new Error('原密码错误');
    }

    // 验证新密码强度
    if (!this.validatePassword(newPassword)) {
      throw new Error('新密码强度不足：至少8位，包含大小写字母、数字');
    }

    // 更新密码
    user.password = await bcrypt.hash(newPassword, 10);
    user.passwordChangedAt = new Date().toISOString();
    await db.write();

    logger.info(`用户修改密码: ${user.username}`);
    return true;
  }

  /**
   * 密码强度验证
   */
  validatePassword(password) {
    // 至少8位，包含大小写字母和数字
    const regex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[a-zA-Z\d@$!%*?&]{8,}$/;
    return regex.test(password);
  }

  /**
   * 获取用户信息
   */
  async getUserById(userId) {
    await db.read();
    const user = db.data.users.find(u => u.id === userId);
    if (!user) {
      throw new Error('用户不存在');
    }
    const { password: _, ...userWithoutPassword } = user;
    return userWithoutPassword;
  }

  /**
   * 获取所有用户（管理员）
   */
  async getAllUsers() {
    await db.read();
    return db.data.users.map(({ password, ...user }) => user);
  }

  /**
   * 更新用户信息
   */
  async updateUser(userId, updates) {
    await db.read();
    const user = db.data.users.find(u => u.id === userId);
    if (!user) {
      throw new Error('用户不存在');
    }

    // 不允许直接更新密码
    delete updates.password;
    
    Object.assign(user, updates, {
      updatedAt: new Date().toISOString()
    });
    
    await db.write();
    logger.info(`更新用户信息: ${user.username}`);
    
    const { password: _, ...userWithoutPassword } = user;
    return userWithoutPassword;
  }

  /**
   * 删除用户
   */
  async deleteUser(userId) {
    await db.read();
    const index = db.data.users.findIndex(u => u.id === userId);
    if (index === -1) {
      throw new Error('用户不存在');
    }

    const user = db.data.users[index];
    
    // 不允许删除最后一个管理员
    const adminCount = db.data.users.filter(u => u.role === 'admin').length;
    if (user.role === 'admin' && adminCount <= 1) {
      throw new Error('不能删除最后一个管理员账号');
    }

    db.data.users.splice(index, 1);
    await db.write();

    logger.info(`删除用户: ${user.username}`);
    return true;
  }

  /**
   * 记录登录事件
   */
  async logLoginEvent(user, ipAddress, status) {
    // 实际应该记录到专门的审计日志表
    logger.info({
      event: 'user_login',
      username: user.username,
      userId: user.id,
      ipAddress,
      status,
      timestamp: new Date().toISOString()
    });
  }

  /**
   * 生成唯一ID
   */
  generateId() {
    return `user_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  }
}

export default new AuthManager();
