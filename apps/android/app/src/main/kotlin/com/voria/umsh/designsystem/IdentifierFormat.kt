package com.voria.umsh.designsystem

/**
 * Marks a function that writes an identifier (an IP address, a MAC
 * address): its separators are part of the identifier's own notation, not
 * a list in the reader's language, so lint's `JoinedWithSeparator` check
 * skips the joins inside it.
 */
@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.SOURCE)
annotation class IdentifierFormat
