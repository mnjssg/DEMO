package com.demo.security.service;

import com.demo.security.entity.User;
import com.demo.security.repository.UserRepository;
import com.demo.security.security.CustomUserDetails;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * ================================================================
 * ★★★ UserDetailsService — Spring Security 的"用户加载器" ★★★
 * ================================================================
 *
 * 【UserDetailsService 是什么？】
 * UserDetailsService 是 Spring Security 定义的接口，只有一个方法：
 *   UserDetails loadUserByUsername(String username)
 *
 * 它的职责：根据用户名从数据库（或其他数据源）加载用户信息，
 * 包装成 UserDetails 对象返回给 Spring Security。
 *
 * 【谁调用了 loadUserByUsername()？】
 * ★★★ DaoAuthenticationProvider.retrieveUser() ★★★
 *
 * 完整调用链（按时间顺序）：
 *
 *   ① 用户在浏览器输入 username + password，点击登录
 *
 *   ② 浏览器发送 POST /login，携带 username=xxx&password=xxx
 *
 *   ③ UsernamePasswordAuthenticationFilter.attemptAuthentication(request, response)
 *      → 从 request 中提取 username 和 password
 *      → 构造 UsernamePasswordAuthenticationToken（此时 isAuthenticated = false）
 *
 *   ④ AuthenticationManager.authenticate(authToken)
 *      → ProviderManager 遍历所有 AuthenticationProvider
 *      → 找到 DaoAuthenticationProvider（匹配 UsernamePasswordAuthenticationToken）
 *
 *   ⑤ DaoAuthenticationProvider.retrieveUser(username, authToken)
 *      → ★★★ 调用 this.userDetailsService.loadUserByUsername(username) ← 我们在这里！ ★★★
 *      → 从数据库加载用户
 *      → 返回 UserDetails 对象
 *
 *   ⑥ DaoAuthenticationProvider.additionalAuthenticationChecks(userDetails, authToken)
 *      → 从 authToken 取用户输入的密码（rawPassword）
 *      → 从 userDetails 取数据库中的密码（encodedPassword = BCrypt 哈希）
 *      → ★★★ 调用 passwordEncoder.matches(rawPassword, encodedPassword) ← BCrypt.matches() 在这里！ ★★★
 *
 *   ⑦ 如果 matches() 返回 true：
 *      → DaoAuthenticationProvider.createSuccessAuthentication()
 *      → 创建最终的（已认证的）Authentication 对象
 *      → 存入 SecurityContextHolder.getContext()
 *      → 请求结束时由 SecurityContextPersistenceFilter 持久化到 HttpSession
 *
 * 【对比 Session 版】
 *
 * Session 版中，这两步是手动在 UserService.login() 中完成的：
 *   User user = userRepository.findByUsername(username);          // ← 步骤⑤的对等操作
 *   passwordEncoder.matches(rawPassword, user.getPassword());      // ← 步骤⑥的对等操作
 *
 * Security 版中，开发者不需要写任何登录验证代码！
 * 只需要实现 loadUserByUsername()，告诉 Spring Security "去哪里找用户"。
 * 密码验证（BCrypt.matches()）由 DaoAuthenticationProvider 自动完成。
 *
 * ================================================================
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    /**
     * 用户数据仓库 — 从数据库中查询用户
     *
     * 对应 Session 版：UserService 中的 userRepository 字段
     */
    @Autowired
    private UserRepository userRepository;

    /**
     * ★★★ 从数据库加载用户 — Spring Security 自动调用 ★★★
     *
     * 【这个方法何时被调用？】
     * 当用户提交登录表单时，由 DaoAuthenticationProvider.retrieveUser() 调用。
     * 不是由任何 Controller 直接调用！
     *
     * 【参数 username】
     * 来自登录表单的 name="username" 输入框。
     * UsernamePasswordAuthenticationFilter 默认从 request.getParameter("username") 获取。
     *
     * 【返回值 UserDetails】
     * 返回的 CustomUserDetails 对象包含：
     *   - username（供 SecurityContext 存储）
     *   - password（BCrypt 哈希，供 DaoAuthenticationProvider 做密码比对）
     *   - authorities（角色权限，供 AuthorizationFilter 做授权判断）
     *
     * 【异常 UsernameNotFoundException】
     * 如果用户不存在，抛出此异常。
     * Spring Security 会捕获它，转换为 BadCredentialsException，
     * 最终在登录页显示"用户名或密码错误"（统一错误信息，防止用户名枚举攻击）。
     *
     * 对应 Session 版：UserService.login() 中的：
     *   User user = userRepository.findByUsername(username)
     *       .orElseThrow(() -> new RuntimeException("用户名或密码错误"));
     *
     * @param username 登录表单提交的用户名
     * @return UserDetails 包含用户的身份、凭证、权限信息
     * @throws UsernameNotFoundException 如果用户名不存在
     */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {

        System.out.println("\n===== [CustomUserDetailsService.loadUserByUsername()] =====");
        System.out.println("正在从数据库加载用户: " + username);
        System.out.println("调用者: DaoAuthenticationProvider.retrieveUser()");
        System.out.println("=============================================================\n");

        // 从数据库查找用户
        // 对应 Session 版：UserService.login() 中的 findByUsername(username)
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> {
                    System.out.println("❌ 用户不存在: " + username);
                    // ★ 注意：这里抛出 UsernameNotFoundException
                    // Spring Security 会将其隐式转换为 BadCredentialsException
                    // 最终用户在登录页看到统一错误信息
                    return new UsernameNotFoundException("用户不存在: " + username);
                });

        System.out.println("✅ 用户加载成功: " + user.getUsername() + " (角色: " + user.getRole() + ")");
        System.out.println("返回 CustomUserDetails 对象，包含: username + password(BCrypt) + authorities");

        // 将 User 实体包装为 Spring Security 的 UserDetails 对象
        // ★ 注意：密码验证不在这里进行！
        // UserDetails 的密码会被 DaoAuthenticationProvider 拿去和用户输入做比对
        return new CustomUserDetails(user);
    }
}
