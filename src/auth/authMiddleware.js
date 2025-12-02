#!/usr/bin/env node

import authManager from './authManager.js';
import logger from '../services/logger.js';

/**
 * JWT认证中间件
 */
export const authenticate = async (req, res, next) => {
  try {
    // 从请求头获取token
    const authHeader = req.headers.authorization;
    
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ 
        error: '未授权访问',
        message: '请提供有效的访问令牌'
      });
    }

    const token = authHeader.substring(7);
    
    // 验证token
    const decoded = authManager.verifyToken(token);
    
    // 获取用户信息
    const user = await authManager.getUserById(decoded.id);
    
    if (!user || user.status !== 'active') {
      return res.status(401).json({ 
        error: '用户不存在或已被禁用'
      });
    }

    // 将用户信息附加到请求对象
    req.user = user;
    next();
  } catch (error) {
    logger.warn(`认证失败: ${error.message}`);
    return res.status(401).json({ 
      error: '认证失败',
      message: error.message
    });
  }
};

/**
 * 角色权限检查中间件
 */
export const requireRole = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: '未授权访问' });
    }

    if (!allowedRoles.includes(req.user.role)) {
      logger.warn(`权限不足: ${req.user.username} 尝试访问需要 ${allowedRoles.join('/')} 权限的资源`);
      return res.status(403).json({ 
        error: '权限不足',
        message: `需要 ${allowedRoles.join(' 或 ')} 权限`
      });
    }

    next();
  };
};

/**
 * 可选认证中间件（如果有token则验证，没有也放行）
 */
export const optionalAuth = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.substring(7);
      const decoded = authManager.verifyToken(token);
      const user = await authManager.getUserById(decoded.id);
      req.user = user;
    }
  } catch (error) {
    // 认证失败也继续，只是req.user为undefined
  }
  
  next();
};

/**
 * API密钥认证中间件（用于API调用）
 */
export const apiKeyAuth = (req, res, next) => {
  const apiKey = req.headers['x-api-key'];
  
  if (!apiKey) {
    return res.status(401).json({ 
      error: '缺少API密钥',
      message: '请在请求头中提供 X-API-Key'
    });
  }

  // 验证API密钥（实际应从数据库读取）
  const validApiKey = process.env.API_KEY;
  
  if (apiKey !== validApiKey) {
    logger.warn(`无效的API密钥尝试: ${apiKey.substring(0, 8)}...`);
    return res.status(401).json({ error: 'API密钥无效' });
  }

  next();
};

export default {
  authenticate,
  requireRole,
  optionalAuth,
  apiKeyAuth
};
