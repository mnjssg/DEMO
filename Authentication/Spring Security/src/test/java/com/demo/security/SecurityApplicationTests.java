package com.demo.security;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * ================================================================
 * Spring Boot 上下文冒烟测试
 * ================================================================
 *
 * 验证 Spring 容器能否正常启动（包括所有 Security 自动配置）。
 *
 * 如果这个测试通过，说明：
 *   1. Spring Boot 自动配置成功
 *   2. SecurityConfig 的 Bean 定义没有冲突
 *   3. SecurityFilterChain 构建成功
 *   4. 数据库连接正常
 *   5. 所有依赖注入正确
 *
 * 对应 Session 版：AuthenticationApplicationTests.java — 功能相同
 *
 * ================================================================
 */
@SpringBootTest
class SecurityApplicationTests {

    /**
     * 冒烟测试 — 验证 Spring 容器能否正常启动
     *
     * 这个测试方法不需要任何断言。
     * 如果 Spring 容器无法创建（Bean 冲突、依赖缺失等），
     * @SpringBootTest 本身就会抛出异常导致测试失败。
     *
     * 测试通过 = 容器启动成功。
     */
    @Test
    void contextLoads() {
        // 容器启动成功 = 测试通过
    }
}
