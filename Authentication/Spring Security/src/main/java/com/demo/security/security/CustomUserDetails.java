package com.demo.security.security;

import com.demo.security.entity.User;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;

/**
 * ================================================================
 * ★★★ Spring Security 的"用户身份证" — UserDetails 接口实现 ★★★
 * ================================================================
 *
 * 【UserDetails 是什么？】
 * UserDetails 是 Spring Security 对"用户身份信息"的抽象。
 * 它封装了三个维度的信息：
 *   1. 身份（Identity）    → getUsername() — 你是谁？
 *   2. 凭证（Credential）   → getPassword() — 你如何证明？
 *   3. 权限（Authority）    → getAuthorities() — 你能做什么？
 *
 * 【对比 Session 版的 UserSessionInfo】
 *
 * Session 版：UserSessionInfo 只存了 {userId, username, email}
 *   - 用途：标记"这个人已登录"
 *   - 存于：HttpSession.attribute("SESSION_USER")
 *   - 取出：session.getAttribute("SESSION_USER")
 *   - 权限：无！所有登录用户一视同仁
 *
 * Security 版：CustomUserDetails 存了 {username, password, authorities}
 *   - 用途：标识身份 + 凭证 + 权限
 *   - 存于：Authentication.principal → SecurityContext → SecurityContextHolder (ThreadLocal)
 *   - 取出：SecurityContextHolder.getContext().getAuthentication().getPrincipal()
 *   - 权限：通过 getAuthorities() 返回角色列表
 *
 * 【关键设计选择：组合 vs 继承】
 * 这里使用组合（持有 User 实体引用）而非继承 User 实体。
 * 原因：
 *   1. UserDetails 是一个"安全视角"的用户抽象，User 是"持久化视角"的用户模型
 *   2. 两者职责不同，不应耦合
 *   3. 组合比继承更灵活（可以包装任何用户对象）
 *
 * ================================================================
 */
public class CustomUserDetails implements UserDetails {

    /**
     * ★ 持有 User 实体引用（组合，不是继承）
     * 通过 user 对象桥接到数据库中的真实用户数据
     */
    private final User user;

    /**
     * 构造方法 — 接收一个 User 实体来构建 UserDetails
     */
    public CustomUserDetails(User user) {
        this.user = user;
    }

    // ================================================================
    // 1. 权限相关
    // ================================================================

    /**
     * ★★★ 返回用户的权限列表 ★★★
     *
     * 这个方法在以下场景被调用：
     * 1. 授权阶段：AuthorizationFilter 检查 .hasRole("ADMIN") 时
     *    → 遍历 getAuthorities() 返回的列表
     *    → 检查是否存在 "ROLE_ADMIN"
     *
     * 2. Thymeleaf 模板：sec:authorize="hasRole('ROLE_ADMIN')"
     *    → 同样遍历 getAuthorities() 判断
     *
     * 3. 方法级安全：@PreAuthorize("hasRole('ADMIN')")
     *    → AOP 拦截器调用 getAuthorities() 判断
     *
     * 【SimpleGrantedAuthority vs 自定义 Authority】
     * SimpleGrantedAuthority 是 Spring Security 提供的标准实现：
     *   new SimpleGrantedAuthority("ROLE_ADMIN")
     * 等价于一个"权限标签"，内部只有一个字符串。
     *
     * 【为什么返回 List 而不是单个？】
     * 一个用户可以有多个角色/权限，例如：
     *   - ROLE_USER
     *   - ROLE_ADMIN
     *   - READ_PRIVILEGE
     *   - WRITE_PRIVILEGE
     * 本教学 Demo 中每个用户只有一个角色，简化为单元素列表。
     *
     * 对应 Session 版：无！Session 版没有权限概念
     */
    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        // 将数据库中的 role 字段（如 "ROLE_ADMIN"）转换为 SimpleGrantedAuthority
        return List.of(new SimpleGrantedAuthority(user.getRole()));
    }

    // ================================================================
    // 2. 凭证相关
    // ================================================================

    /**
     * ★★★ 返回密码（BCrypt 哈希值） ★★★
     *
     * ★ 这个方法被 DaoAuthenticationProvider 调用 ★
     *
     * 调用链：
     *   DaoAuthenticationProvider.additionalAuthenticationChecks()
     *     → 取出 UserDetails.getPassword() ← 获取数据库中的加密密码
     *     → 调用 passwordEncoder.matches(rawPasswordFromLogin, encodedPasswordFromDB)
     *     → BCrypt.matches() 内部比较
     *
     * ★ 这就是 "BCrypt.matches() 在哪里调用？" 的答案：
     *   在 DaoAuthenticationProvider.additionalAuthenticationChecks() 方法内部！
     *   开发者不需要手动调用！
     *
     * 对应 Session 版：UserService.login() 中的这行代码：
     *   if (!passwordEncoder.matches(rawPassword, user.getPassword())) { ... }
     * Session 版需要开发者手动调用 matches()，
     * Security 版由 DaoAuthenticationProvider 自动调用。
     */
    @Override
    public String getPassword() {
        return user.getPassword();
    }

    // ================================================================
    // 3. 身份相关
    // ================================================================

    /**
     * ★★★ 返回用户名（登录标识） ★★★
     *
     * ★ 这个方法被 DaoAuthenticationProvider 调用 ★
     *
     * 调用链：
     *   DaoAuthenticationProvider.retrieveUser()
     *     → 调用 UserDetailsService.loadUserByUsername(username)
     *     → 加载用户后，DaoAuthenticationProvider 获取 UserDetails.getUsername()
     *     → 用于日志记录和审计
     *
     * ★ 这也是 Principal.getName() 的返回值来源 ★
     * 在 Controller 中调用 principal.getName() 实际返回的就是这个 username。
     *
     * 对应 Session 版：UserSessionInfo 中的 username 字段
     */
    @Override
    public String getUsername() {
        return user.getUsername();
    }

    // ================================================================
    // 4. 账户状态检查（四个 boolean 方法）
    // ================================================================
    // Spring Security 支持账户锁定、过期、禁用等高级功能。
    // DaoAuthenticationProvider 在认证前会依次检查这 4 个方法。
    // 任何一个返回 false 都会导致认证失败，并抛出对应的异常：
    //   - LockedException
    //   - DisabledException
    //   - AccountExpiredException
    //   - CredentialsExpiredException
    //
    // 教学 Demo 中全部返回 true（不做这些高级限制）。
    // ================================================================

    /**
     * 账户是否未过期？
     * 返回 false → 抛出 AccountExpiredException
     */
    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    /**
     * 账户是否未锁定？
     * 返回 false → 抛出 LockedException
     */
    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    /**
     * 凭证（密码）是否未过期？
     * 返回 false → 抛出 CredentialsExpiredException
     */
    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    /**
     * 账户是否可用（启用）？
     * 返回 false → 抛出 DisabledException
     */
    @Override
    public boolean isEnabled() {
        return true;
    }

    // ================================================================
    // 5. 额外方法 — 获取原始 User 实体
    // ================================================================

    /**
     * 获取原始 User 实体（非 UserDetails 接口方法）
     * 当需要显示用户邮箱、创建时间等信息时使用。
     *
     * 在 HomeController 中：
     *   CustomUserDetails userDetails = (CustomUserDetails) authentication.getPrincipal();
     *   User user = userDetails.getUser(); // 获取完整的用户信息
     */
    public User getUser() {
        return user;
    }

    /**
     * toString — 安全输出（不打印密码）
     */
    @Override
    public String toString() {
        return "CustomUserDetails{" +
                "username='" + user.getUsername() + '\'' +
                ", email='" + user.getEmail() + '\'' +
                ", role='" + user.getRole() + '\'' +
                ", authorities=" + getAuthorities() +
                '}';
    }
}
