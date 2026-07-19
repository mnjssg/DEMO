package com.demo.security.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

/**
 * ================================================================
 * 用户实体 — JPA 映射到数据库 users 表
 * ================================================================
 *
 * 【与 Session 版 User.java 的区别】
 * 新增了 role 字段（String），用于存储角色信息。
 * Session 版没有角色概念——所有登录用户权限相同，
 * 只区分"已登录"和"未登录"两种状态。
 *
 * Security 版引入 ROLE_USER 和 ROLE_ADMIN 两个角色，
 * 用于展示 Spring Security 的"基于角色的访问控制（RBAC）"能力。
 *
 * 【ROLE_ 前缀规范】
 * Spring Security 的 hasRole("USER") 方法会自动在参数前添加 "ROLE_" 前缀，
 * 然后去 GrantedAuthority 列表中查找 "ROLE_USER"。
 * 所以数据库里必须存 "ROLE_USER" 而不是 "USER"。
 *
 * 如果用 hasAuthority("ROLE_USER")，则不做前缀添加，直接匹配。
 *
 * 【为什么不用 @Enumerated 枚举？】
 * 教学项目中用 String 更直观——可以直接在 H2 控制台看到 "ROLE_USER" 字符串，
 * 而不需要理解枚举的 ORDINAL vs STRING 映射。
 *
 * ================================================================
 */
@Entity
@Table(name = "users") // 表名用复数 users，因为 user 在 SQL 中是保留字
public class User {

    /**
     * 主键，数据库自动生成
     */
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * 用户名，用于登录
     * Spring Security 的 UserDetails.getUsername() 返回这个字段
     * DaoAuthenticationProvider 会用这个用户名去数据库查用户
     *
     * 对应 Session 版：UserService.login() 中的 findByUsername(username)
     */
    @Column(nullable = false, unique = true, length = 50)
    private String username;

    /**
     * 邮箱
     */
    @Column(nullable = false, unique = true, length = 100)
    private String email;

    /**
     * 密码 — BCrypt 哈希后的值（不是明文！）
     *
     * 【密码存储流程】
     * 1. 注册时：UserService.register() → BCryptPasswordEncoder.encode(rawPassword)
     *    得到类似 "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy" 的字符串
     *
     * 2. 登录时：DaoAuthenticationProvider 自动调用 BCryptPasswordEncoder.matches(rawPassword, encodedPassword)
     *    这个方法在 DaoAuthenticationProvider.additionalAuthenticationChecks() 内部被调用
     *    开发者在 Security 版中完全不写 matches() 调用！
     *
     * 对应 Session 版：UserService.login() 中手动调用 passwordEncoder.matches(rawPassword, user.getPassword())
     *
     * length=200：BCrypt 输出固定 60 字符，200 完全够用（预留安全余量）
     */
    @Column(nullable = false, length = 200)
    private String password;

    /**
     * ★★★ 角色字段（Security 版新增，Session 版没有） ★★★
     *
     * 存储格式：必须是 "ROLE_USER" 或 "ROLE_ADMIN"
     * （Spring Security 的 hasRole() 要求 ROLE_ 前缀）
     *
     * 角色在以下场景使用：
     * 1. CustomUserDetails.getAuthorities() — 将 role 转为 SimpleGrantedAuthority
     * 2. SecurityConfig.authorizeHttpRequests() — .hasRole("USER") / .hasRole("ADMIN")
     * 3. Thymeleaf 模板 — sec:authorize="hasRole('ROLE_ADMIN')"
     *
     * Session 版没有 role 字段 —— 所有登录用户权限相同，
     * AuthenticationInterceptor 只检查 session 是否为 null。
     */
    @Column(nullable = false, length = 30)
    private String role;

    /**
     * 账户创建时间，由 @PrePersist 自动设置
     */
    @Column(nullable = false)
    private LocalDateTime createdAt;

    // ================================================================
    // 构造方法
    // ================================================================

    /**
     * JPA 要求无参构造方法
     */
    public User() {
    }

    /**
     * 便捷构造方法（注册时使用）
     * role 默认为 ROLE_USER（注册后可在 H2 控制台手动改为 ROLE_ADMIN）
     */
    public User(String username, String email, String password) {
        this.username = username;
        this.email = email;
        this.password = password;
        this.role = "ROLE_USER"; // ★ 默认角色：普通用户
    }

    // ================================================================
    // JPA 生命周期回调
    // ================================================================

    /**
     * 在 JPA persist 之前自动调用
     * 设置账户创建时间为当前时间
     */
    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
    }

    // ================================================================
    // Getter / Setter
    // ================================================================

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }

    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }

    // ================================================================
    // toString
    // ================================================================

    /**
     * ★ 注意：toString() 故意不打印 password 字段
     * 防止在日志中意外泄露密码哈希值
     */
    @Override
    public String toString() {
        return "User{" +
                "id=" + id +
                ", username='" + username + '\'' +
                ", email='" + email + '\'' +
                ", role='" + role + '\'' +
                ", createdAt=" + createdAt +
                '}';
    }
}
