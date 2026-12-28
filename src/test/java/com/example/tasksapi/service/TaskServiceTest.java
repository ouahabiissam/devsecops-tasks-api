package com.example.tasksapi.service;

import com.example.tasksapi.dto.TaskRequest;
import com.example.tasksapi.dto.TaskResponse;
import com.example.tasksapi.exception.TaskNotFoundException;
import com.example.tasksapi.model.Task;
import com.example.tasksapi.repository.TaskRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class TaskServiceTest {

    @Mock
    private TaskRepository taskRepository;

    @InjectMocks
    private TaskService taskService;

    @Test
    void createShouldTrimTitleAndReturnSavedTask() {
        TaskRequest request = new TaskRequest("  Write CI workflow  ", "Add GitHub Actions", false);
        Task saved = new Task("Write CI workflow", "Add GitHub Actions", false);
        saved.setId(1L);
        saved.setCreatedAt(Instant.now());

        when(taskRepository.save(any(Task.class))).thenReturn(saved);

        TaskResponse response = taskService.create(request);

        assertThat(response.id()).isEqualTo(1L);
        assertThat(response.title()).isEqualTo("Write CI workflow");
        assertThat(response.description()).isEqualTo("Add GitHub Actions");
        assertThat(response.completed()).isFalse();
        assertThat(response.createdAt()).isNotNull();
    }

    @Test
    void findAllShouldReturnMappedTasks() {
        Task task1 = new Task("Task 1", "First", false);
        task1.setId(1L);
        task1.setCreatedAt(Instant.now());

        Task task2 = new Task("Task 2", "Second", true);
        task2.setId(2L);
        task2.setCreatedAt(Instant.now());

        when(taskRepository.findAll()).thenReturn(List.of(task1, task2));

        List<TaskResponse> results = taskService.findAll();

        assertThat(results).hasSize(2);
        assertThat(results).extracting(TaskResponse::title).containsExactly("Task 1", "Task 2");
    }

    @Test
    void findByIdShouldThrowWhenTaskDoesNotExist() {
        when(taskRepository.findById(99L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> taskService.findById(99L))
                .isInstanceOf(TaskNotFoundException.class)
                .hasMessageContaining("99");
    }

    @Test
    void deleteShouldRemoveExistingTask() {
        when(taskRepository.existsById(1L)).thenReturn(true);

        taskService.delete(1L);

        verify(taskRepository).deleteById(1L);
    }

    @Test
    void deleteShouldThrowWhenTaskDoesNotExist() {
        when(taskRepository.existsById(42L)).thenReturn(false);

        assertThatThrownBy(() -> taskService.delete(42L))
                .isInstanceOf(TaskNotFoundException.class)
                .hasMessageContaining("42");
    }
}
