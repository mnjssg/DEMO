package com.demo.security.repository;

import com.demo.security.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

/**
 * ================================================================
 * 用户数据访问层 — Spring Data JPA 仓库
 * ================================================================
 *
 * 【Spring Data JPA 的魔法】
 * 只需要声明接口和方法签名，不需要写实现类！
 * Spring Data JPA 根据方法名自动生成 SQL：
 *
 *   findByUsername("demo")
 *   → SELECT * FROM users WHERE username = 'demo'
 *
 *   existsByUsername("demo")
 *   → SELECT COUNT(*) > 0 FROM users WHERE username = 'demo'
 *
 * 【与 Session 版 UserRepository.java 的区别】
 * 完全相同的方法声明，没有任何变化。
 *
 * 但调用者不同：
 * Session 版 → UserService.login() 中手动调用
 * Security 版 → CustomUserDetailsService.loadUserByUsername() 中调用
 *                （由 DaoAuthenticationProvider 自动触发）
 *
 * ================================================================
 */
@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    /**
     * 根据用户名查找用户
     *
     * ★★★ 这个方法被 CustomUserDetailsService.loadUserByUsername() 调用 ★★★
     *
     * 调用链：
     *   UsernamePasswordAuthenticationFilter（拦截 POST /login）
     *     → AuthenticationManager.authenticate()
     *       → DaoAuthenticationProvider.retrieveUser()
     *         → CustomUserDetailsService.loadUserByUsername(username)
     *           → ★ userRepository.findByUsername(username) ← 我们在这里！
     *
     * 对应 Session 版：UserService.login() 中调用 userRepository.findByUsername(username)
     * 区别：Session 版是自己写的 Service 调用 → Security 版是框架的 Provider 间接调用
     */
    Optional<User> findByUsername(String username);

    /**
     * 根据邮箱查找用户（注册时检查邮箱是否已占用）
     */
    Optional<User> findByEmail(String email);

    /**
     * 检查用户名是否已存在（注册时验证）
     */
    boolean existsByUsername(String username);

    /**
     * 检查邮箱是否已注册（注册时验证）
     */
    boolean existsByEmail(String email);
}
