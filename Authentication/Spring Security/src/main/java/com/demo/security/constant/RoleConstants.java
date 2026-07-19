package com.demo.security.constant;

/**
 * ================================================================
 * 角色常量
 * ================================================================
 *
 * 定义系统中用到的角色名称。
 * 使用常量而非字符串字面量，避免拼写错误。
 *
 * 【ROLE_ 前缀的重要性】
 * Spring Security 的 hasRole("USER") 方法会在内部自动拼接成 "ROLE_USER"，
 * 然后去 GrantedAuthority 列表中精确匹配。
 *
 * 而 hasAuthority("ROLE_USER") 则直接匹配，不做任何前缀处理。
 *
 * 推荐使用 hasRole()，因为：
 * 1. 代码更简洁：hasRole("USER") vs hasAuthority("ROLE_USER")
 * 2. 语义更清晰：表达的是"角色"而非"权限"
 * 3. 符合 Spring Security 的设计惯例
 *
 * 【对应 Session 版】
 * Session 版有 SessionConstants.java（定义 "SESSION_USER" 这个 Session Key）
 * Security 版的 RoleConstants.java 只定义角色常量，
 * 不再需要定义 Session Key（因为 SecurityContext 的管理由 Spring Security 自动完成）
 *
 * ================================================================
 */
public final class RoleConstants {

    /**
     * 普通用户角色
     * 数据库存储值："ROLE_USER"
     * SecurityConfig 中使用：.hasRole("USER")
     * Thymeleaf 中使用：sec:authorize="hasRole('ROLE_USER')"
     */
    public static final String ROLE_USER = "ROLE_USER";

    /**
     * 管理员角色
     * 数据库存储值："ROLE_ADMIN"
     * SecurityConfig 中使用：.hasRole("ADMIN")
     * Thymeleaf 中使用：sec:authorize="hasRole('ROLE_ADMIN')"
     */
    public static final String ROLE_ADMIN = "ROLE_ADMIN";

    /**
     * 私有构造方法，防止实例化常量类
     */
    private RoleConstants() {
        throw new UnsupportedOperationException("常量类不允许实例化");
    }
}
