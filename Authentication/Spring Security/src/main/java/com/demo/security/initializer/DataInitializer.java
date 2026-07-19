package com.demo.security.initializer;

import com.demo.security.constant.RoleConstants;
import com.demo.security.entity.User;
import com.demo.security.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * ================================================================
 * 演示数据初始化器
 * ================================================================
 *
 * 实现 CommandLineRunner 接口，在 Spring Boot 启动完成后自动执行。
 * 用于在 H2 内存数据库中预置演示账户。
 *
 * 【与 Session 版 DataInitializer.java 的区别】
 *
 * Session 版只有一个演示账户（demo / password123），没有角色。
 * Security 版有两个演示账户，展示了 ROLE_USER 和 ROLE_ADMIN 两种角色：
 *
 *   ① demo / password123 — ROLE_ADMIN（管理员）
 *        → 可以访问：/home、/user、/admin
 *
 *   ② user / password123 — ROLE_USER（普通用户）
 *        → 可以访问：/home、/user
 *        → 访问 /admin 会看到 403 页面（access-denied）
 *
 * 这两个账户用于教学演示 Spring Security 的基于角色的访问控制（RBAC）。
 *
 * ================================================================
 */
@Component
public class DataInitializer implements CommandLineRunner {

    @Autowired
    private UserRepository userRepository;

    /**
     * BCryptPasswordEncoder — 在 SecurityConfig 中定义为 Bean
     * 用于对演示账户的密码进行 BCrypt 加密
     *
     * 对应 Session 版：相同的加密逻辑
     */
    @Autowired
    private BCryptPasswordEncoder passwordEncoder;

    /**
     * Spring Boot 启动完成后自动执行
     *
     * 【执行时机】
     * 当 Spring 容器完全初始化后，所有 Bean 都已就绪时执行。
     * 在 Tomcat 开始接受 HTTP 请求之前运行。
     *
     * 【幂等性】
     * 检查数据库是否已有数据（userRepository.count() > 0），
     * 如果有则不重复插入（避免每次重启都创建重复账户）。
     */
    @Override
    public void run(String... args) {

        System.out.println("\n==============================================================");
        System.out.println("    [DataInitializer] 检查是否需要初始化演示数据...");
        System.out.println("==============================================================\n");

        // 如果数据库中已有数据（比如之前运行过），跳过初始化
        if (userRepository.count() > 0) {
            System.out.println("✅ 数据库中已有 " + userRepository.count() + " 个用户，跳过初始化");
            return;
        }

        // ---------------------------------------------------------------
        // 创建演示账户 1：管理员 (ROLE_ADMIN)
        // ---------------------------------------------------------------
        // 对应 Session 版的演示账户 demo / password123
        // 但在 Security 版中升级为 ROLE_ADMIN，增加了管理后台访问权限
        User admin = new User();
        admin.setUsername("demo");
        admin.setEmail("demo@example.com");
        admin.setPassword(passwordEncoder.encode("password123"));
        admin.setRole(RoleConstants.ROLE_ADMIN);  // ★ 角色：管理员

        userRepository.save(admin);
        System.out.println("✅ 创建管理员账户：");
        System.out.println("   用户名: " + admin.getUsername());
        System.out.println("   密码: password123 (BCrypt 加密存储)");
        System.out.println("   角色: " + admin.getRole());
        System.out.println("   权限：可访问 /home、/user、/admin");
        System.out.println();

        // ---------------------------------------------------------------
        // 创建演示账户 2：普通用户 (ROLE_USER)
        // ---------------------------------------------------------------
        // Security 版新增——用于演示"已登录但权限不足"的场景
        User normalUser = new User();
        normalUser.setUsername("user");
        normalUser.setEmail("user@example.com");
        normalUser.setPassword(passwordEncoder.encode("password123"));
        normalUser.setRole(RoleConstants.ROLE_USER);  // ★ 角色：普通用户

        userRepository.save(normalUser);
        System.out.println("✅ 创建普通用户账户：");
        System.out.println("   用户名: " + normalUser.getUsername());
        System.out.println("   密码: password123 (BCrypt 加密存储)");
        System.out.println("   角色: " + normalUser.getRole());
        System.out.println("   权限：可访问 /home、/user；访问 /admin 会看到 403");
        System.out.println();

        // ---------------------------------------------------------------
        // BCrypt 加密验证测试
        // ---------------------------------------------------------------
        // 验证密码加密是否正常工作
        // 这与 Session 版的测试完全相同
        System.out.println("==============================================================");
        System.out.println("    BCrypt 密码加密验证测试");
        System.out.println("==============================================================");

        String testPassword = "password123";
        String encodedPassword = admin.getPassword();

        System.out.println("明文密码: " + testPassword);
        System.out.println("BCrypt 哈希: " + encodedPassword);
        System.out.println("哈希长度: " + encodedPassword.length() + " 字符");
        System.out.println("BCrypt 格式: $2a$10$[22字符随机盐][31字符哈希]");

        // 验证正确密码
        boolean correctMatch = passwordEncoder.matches(testPassword, encodedPassword);
        System.out.println("\n正确密码验证 (password123): " + (correctMatch ? "✅ 匹配" : "❌ 不匹配"));

        // 验证错误密码
        boolean wrongMatch = passwordEncoder.matches("wrong_password", encodedPassword);
        System.out.println("错误密码验证 (wrong_password): " + (wrongMatch ? "✅ 匹配 (异常!)" : "❌ 不匹配 (正常)"));

        System.out.println("\n==============================================================");
        System.out.println("    演示数据初始化完成！");
        System.out.println("    访问 http://localhost:8082/login 开始使用");
        System.out.println("==============================================================\n");
    }
}
