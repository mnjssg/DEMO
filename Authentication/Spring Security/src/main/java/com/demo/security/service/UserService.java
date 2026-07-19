package com.demo.security.service;

import com.demo.security.entity.User;
import com.demo.security.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * ================================================================
 * 用户业务逻辑 — 只保留注册功能
 * ================================================================
 *
 * 【与 Session 版 UserService.java 的区别】
 *
 * Session 版的 UserService 有两个方法：
 *   1. register() — 注册新用户
 *   2. login()    — 验证用户名密码 ← ★ Security 版不再需要！
 *
 * Security 版的 UserService 只有一个方法：
 *   1. register() — 注册新用户
 *
 * 【为什么 login() 方法不需要了？】
 * Session 版的 login() 方法做了三件事：
 *   ① userRepository.findByUsername(username)   — 从数据库查找用户
 *   ② passwordEncoder.matches(raw, encoded)      — 验证密码
 *   ③ 返回 User 对象（调用方将其存入 HttpSession）
 *
 * Security 版中这三件事由框架自动完成：
 *   ① CustomUserDetailsService.loadUserByUsername()     — 代替步骤①
 *   ② DaoAuthenticationProvider.additionalAuthenticationChecks() — 代替步骤②
 *   ③ SecurityContextPersistenceFilter                   — 代替步骤③
 *
 * 详见 CustomUserDetailsService.java 中的调用链注释。
 *
 * ================================================================
 */
@Service
public class UserService {

    @Autowired
    private UserRepository userRepository;

    /**
     * BCryptPasswordEncoder — 定义在 SecurityConfig 中
     * Spring Security 的 DaoAuthenticationProvider 也用同一个 Bean 做密码验证
     *
     * 对比 Session 版：Session 版的 PasswordEncoder 定义在独立的 PasswordEncoderConfig 类中
     * Security 版合并到 SecurityConfig 中
     */
    @Autowired
    private BCryptPasswordEncoder passwordEncoder;

    /**
     * ★ 注册新用户
     *
     * 流程：
     *   1. 检查用户名是否已存在
     *   2. 检查邮箱是否已注册
     *   3. BCrypt 加密密码
     *   4. 保存用户到数据库
     *   5. 返回保存后的 User 对象
     *
     * ★ 注意：注册后默认角色是 ROLE_USER
     * 如果需要管理员权限，需要手动在 H2 控制台中修改 role 字段为 ROLE_ADMIN
     * 或在 DataInitializer 中预置管理员账户
     *
     * @param username 用户名（不可重复）
     * @param email    邮箱（不可重复）
     * @param rawPassword 明文密码（会被 BCrypt 加密后存储）
     * @return 保存成功的 User 对象
     * @throws RuntimeException 如果用户名或邮箱已被使用
     */
    public User register(String username, String email, String rawPassword) {

        System.out.println("\n===== [UserService.register()] =====");
        System.out.println("用户名: " + username);
        System.out.println("邮箱: " + email);
        System.out.println("=====================================\n");

        // 1. 检查用户名是否已存在
        if (userRepository.existsByUsername(username)) {
            throw new RuntimeException("用户名已被使用");
        }

        // 2. 检查邮箱是否已注册
        if (userRepository.existsByEmail(email)) {
            throw new RuntimeException("邮箱已被注册");
        }

        // 3. ★ BCrypt 哈希密码
        //    与 Session 版完全相同：passwordEncoder.encode(rawPassword)
        //    内部调用 BCrypt.hashpw(rawPassword, BCrypt.gensalt(10))
        //    生成格式：$2a$10$[22字符随机盐][31字符哈希值]
        //
        //    对比：Session 版这一步在 UserService.register() 中
        //    Security 版这一步也在 UserService.register() 中（注册时的加密逻辑不变）
        String encodedPassword = passwordEncoder.encode(rawPassword);
        System.out.println("BCrypt 加密后的密码: " + encodedPassword);

        // 4. 创建用户对象
        User user = new User(username, email, encodedPassword);
        // ★ role 默认在 User 构造方法中设为 "ROLE_USER"，无需再次设置

        // 5. 保存到数据库
        User savedUser = userRepository.save(user);
        System.out.println("✅ 用户注册成功，ID: " + savedUser.getId());

        return savedUser;
    }

    // ================================================================
    // ★★★ 以下方法已被 Spring Security 替代，不再需要 ★★★
    // ================================================================

    /*
     * ┌─────────────────────────────────────────────────────────────┐
     * │                                                             │
     * │  ❌ Session 版的 login() 方法被 Spring Security 替代了：   │
     * │                                                             │
     * │  原方法：                                                     │
     * │  public User login(String username, String rawPassword) {   │
     * │      User user = userRepository.findByUsername(username);   │
     * │      passwordEncoder.matches(rawPassword, user.getPassword());│
     * │      return user;                                           │
     * │  }                                                          │
     * │                                                             │
     * │  替代方案：                                                   │
     * │  ① 查用户 → CustomUserDetailsService.loadUserByUsername()  │
     * │  ② 验密码 → DaoAuthenticationProvider 自动调用 BCrypt.matches() │
     * │                                                             │
     * └─────────────────────────────────────────────────────────────┘
     */
}
